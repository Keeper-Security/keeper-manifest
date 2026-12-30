"""Regression & performance tests for PAM bugs P1-P15 and large-scale speedup architecture."""

from __future__ import annotations

import json
import types
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from keeper_manifest.core import compute_diff
from keeper_manifest.core.credential_refs import (
    CREDENTIAL_REF_KEYS,
    CredentialResolver,
    resolve_manifest_credentials,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, decode_marker, encode_marker
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.providers._commander import transport_helpers
from keeper_manifest.providers._commander.pam_fast_batch import (
    apply_pam_fast_batch,
    is_pam_fast_batch_enabled,
)
from keeper_manifest.providers._commander.provider_helpers import _pilot_project_batch
from keeper_manifest.providers._commander_cli_helpers import (
    _payload_for_extend,
    _secret_str_redacted_default,
)
from keeper_manifest.providers._commander_handlers import pam_core as pam_core_mod
from keeper_manifest.providers._commander_handlers.vault import VaultHandler
from keeper_manifest.providers._commander_mixins import pam_core as pam_core_mixin
from keeper_manifest.providers.commander_cli import (
    _IN_PROCESS_VAULT_COMMANDS,
    CommanderCliProvider,
    _build_pam_connection_edit_argv,
    _resolve_post_import_tuning_argvs,
)


def _bare_provider(
    monkeypatch: pytest.MonkeyPatch,
    manifest_source: dict[str, Any] | None = None,
) -> CommanderCliProvider:
    monkeypatch.setattr(pam_core_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(pam_core_mixin, "_detect_unsupported_capabilities", lambda *_a, **_kw: [])
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._manifest_source = manifest_source or {"version": "1", "name": "kcm-mirror"}
    provider._manifest_name = str(provider._manifest_source.get("name") or "kcm-mirror")
    provider._folder_uid = None
    provider.last_resolved_folder_uid = None
    provider.last_resolved_users_folder_uid = None
    provider._keeper_params = None
    provider._last_in_process_params = None
    provider._service_mode = False
    provider._apply_manifest_path = None
    provider._active_prebatched_share_uids = frozenset()
    return provider


# ── P1: Symmetric Users/Resources SF resolution & vault-root SFs ─────────────


def test_p1_resolve_pam_config_symmetric_resources_and_vault_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _bare_provider(monkeypatch)
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [{"gateway_uid": "GW1", "gateway_name": "gw-1", "app_uid": "APP1"}],
    )
    monkeypatch.setattr(
        provider,
        "_pam_config_rows",
        lambda: [
            {
                "config_uid": "CFG_UID_1",
                "config_name": "KCM Mirror - GW1",
                "gateway_uid": "GW1",
                "shared_folder_uid": "RES_ROOT_UID",
                "shared_folder_title": "KCM Mirror - GW1 - Resources",
            }
        ],
    )

    cmds: list[list[str]] = []

    def fake_run_cmd(args: list[str]) -> str:
        cmds.append(args)
        if args == ["get", "RES_ROOT_UID", "--format", "json"]:
            # Vault-root shared folder has empty parent_uid
            return json.dumps({"uid": "RES_ROOT_UID", "parent_uid": ""})
        if args == ["ls", "--format", "json"]:
            return json.dumps(
                [
                    {
                        "type": "shared_folder",
                        "uid": "RES_ROOT_UID",
                        "name": "KCM Mirror - GW1 - Resources",
                    },
                    {
                        "type": "shared_folder",
                        "uid": "USR_ROOT_UID",
                        "name": "KCM Mirror - GW1 - Users",
                    },
                ]
            )
        raise AssertionError(f"unexpected cmd: {args}")

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)

    info = provider._resolve_pam_config_by_keeper_uid("CFG_UID_1")
    assert info["existing_resources_folder_uid"] == "RES_ROOT_UID"
    assert info["existing_users_folder_uid"] == "USR_ROOT_UID"
    assert info["existing_resources_folder_title"] == "KCM Mirror - GW1 - Resources"
    assert info["existing_users_folder_title"] == "KCM Mirror - GW1 - Users"
    assert ["ls", "--format", "json"] in cmds


def test_p1_resolve_pam_config_case_insensitive_users_sibling_in_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _bare_provider(monkeypatch)
    monkeypatch.setattr(provider, "_pam_gateway_rows", lambda: [])
    monkeypatch.setattr(
        provider,
        "_pam_config_rows",
        lambda: [
            {
                "config_uid": "CFG_UID_2",
                "config_name": "Lab Config",
                "gateway_uid": "",
                "shared_folder_uid": "USR_UID_2",
                "shared_folder_title": "Lab Config - users",
            }
        ],
    )

    def fake_run_cmd(args: list[str]) -> str:
        if args == ["get", "USR_UID_2", "--format", "json"]:
            return json.dumps({"uid": "USR_UID_2", "folder": {"uid": "PARENT_FOLDER"}})
        if args == ["ls", "PARENT_FOLDER", "--format", "json"]:
            return json.dumps(
                [
                    {"type": "shared_folder", "uid": "RES_UID_2", "name": "Lab Config - resources"},
                    {"type": "shared_folder", "uid": "USR_UID_2", "name": "Lab Config - users"},
                ]
            )
        raise AssertionError(f"unexpected cmd: {args}")

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)

    info = provider._resolve_pam_config_by_keeper_uid("CFG_UID_2")
    assert info["existing_users_folder_uid"] == "USR_UID_2"
    assert info["existing_resources_folder_uid"] == "RES_UID_2"


# ── P2: Pass real folder UIDs to pam project extend ──────────────────────────


def test_p2_extend_passes_resolved_and_uid_ref_folder_uids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    res_uid_22 = "ResFolderUid1234567890"
    usr_uid_22 = "UsrFolderUid1234567890"
    manifest_src = {
        "version": "1",
        "name": "kcm-mirror",
        "shared_folders": {
            "resources": {"uid_ref": res_uid_22, "name": "KCM - Resources"},
            "users": {"uid_ref": usr_uid_22, "name": "KCM - Users"},
        },
        "pam_configurations": [
            {
                "uid_ref": "cfg.ref",
                "mode": "reference_existing",
                "title": "KCM Config",
                "keeper_uid": "CfgKeeperUid1234567890",
            }
        ],
        "resources": [
            {
                "uid_ref": "res.1",
                "type": "pamMachine",
                "title": "box-1",
                "pam_configuration_uid_ref": "cfg.ref",
            }
        ],
    }
    provider = _bare_provider(monkeypatch, manifest_src)
    monkeypatch.setattr(
        provider,
        "_resolve_pam_config_by_keeper_uid",
        lambda _uid: {
            "config_uid": "CfgKeeperUid1234567890",
            "config_name": "KCM Config",
            "app_uid": "APP1",
            "existing_resources_folder_title": "KCM - Resources",
            "existing_users_folder_title": "KCM - Users",
            "existing_resources_folder_uid": res_uid_22,
            "existing_users_folder_uid": usr_uid_22,
        },
    )
    import keeper_manifest.providers.commander_version as cv_mod

    monkeypatch.setattr(cv_mod, "supports_pam_project_extend_folders", lambda: True)

    captured_cmds: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: captured_cmds.append(args) or "")

    change = Change(ChangeKind.CREATE, "res.1", "pamMachine", "box-1", after={"title": "box-1"})
    provider.apply_plan(Plan("kcm-mirror", [change], ["res.1"]), dry_run=True)

    extend_cmd = next(c for c in captured_cmds if c[:3] == ["pam", "project", "extend"])
    assert "--resources-folder" in extend_cmd
    assert extend_cmd[extend_cmd.index("--resources-folder") + 1] == res_uid_22
    assert "--users-folder" in extend_cmd
    assert extend_cmd[extend_cmd.index("--users-folder") + 1] == usr_uid_22


# ── P4 + P15: RDP ignore_server_cert on pamMachine + mssql -> sql-server ────


def test_p4_rdp_ignore_server_cert_allowed_in_model_and_schema() -> None:
    doc = {
        "version": "1",
        "name": "rdp-cert-test",
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "mode": "reference_existing",
                "title": "Config 1",
                "keeper_uid": "CfgKeeperUid1234567890",
            }
        ],
        "resources": [
            {
                "uid_ref": "res.rdp",
                "type": "pamMachine",
                "title": "win-rdp-01",
                "host": "10.0.0.10",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {
                    "connection": {
                        "protocol": "rdp",
                        "port": 3389,
                        "ignore_server_cert": True,
                    }
                },
            }
        ],
    }
    assert validate_manifest(doc) == "pam-environment.v1"
    parsed = Manifest.model_validate(doc)
    assert parsed.resources[0].pam_settings is not None
    assert parsed.resources[0].pam_settings.connection is not None
    assert parsed.resources[0].pam_settings.connection.ignore_server_cert is True


def test_p15_mssql_protocol_maps_to_sql_server_in_connection_edit() -> None:
    resource = {
        "type": "pamDatabase",
        "pam_configuration_uid_ref": "cfg.1",
        "pam_settings": {"connection": {"protocol": "mssql", "port": 1433}},
    }
    argv = _build_pam_connection_edit_argv("DB_UID", resource, {"cfg.1": "CFG_UID"})
    assert argv is not None
    assert "--protocol" in argv
    assert argv[argv.index("--protocol") + 1] == "sql-server"


def test_build_pam_connection_edit_argv_includes_18_2_0_extended_flags() -> None:
    resource = {
        "type": "pamMachine",
        "pam_configuration_uid_ref": "cfg.1",
        "pam_settings": {
            "connection": {
                "protocol": "rdp",
                "disable_copy": True,
                "disable_paste": False,
                "ignore_server_cert": True,
                "security": "nla",
                "sftp": {"enable_sftp": True},
            }
        },
    }
    argv = _build_pam_connection_edit_argv("HOST_UID", resource, {"cfg.1": "CFG_UID"})
    assert argv is not None
    assert argv[argv.index("--allow-copy") + 1] == "off"
    assert argv[argv.index("--allow-paste") + 1] == "on"
    assert argv[argv.index("--ignore-server-cert") + 1] == "on"
    assert argv[argv.index("--security-mode") + 1] == "nla"
    assert argv[argv.index("--sftp") + 1] == "on"


# ── P5: private_key_env_ref / private_key_ksm_ref ────────────────────────────


def test_p5_private_key_refs_validate_resolve_and_non_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "private_key_env_ref" in CREDENTIAL_REF_KEYS
    assert "private_key_ksm_ref" in CREDENTIAL_REF_KEYS

    doc: dict[str, Any] = {
        "version": "1",
        "name": "ssh-key-test",
        "users": [
            {
                "uid_ref": "usr.env",
                "type": "pamUser",
                "title": "ssh-env-user",
                "login": "ubuntu",
                "private_key_env_ref": "TEST_SSH_PEM_KEY",  # pragma: allowlist secret
            },
            {
                "uid_ref": "usr.ksm",
                "type": "pamUser",
                "title": "ssh-ksm-user",
                "login": "ec2-user",
                "private_key_ksm_ref": "AbCdEf1234567890123456:privateKey",  # pragma: allowlist secret
            },
        ],
    }
    assert validate_manifest(doc) == "pam-environment.v1"
    parsed = Manifest.model_validate(doc)
    assert parsed.users[0].private_key_env_ref == "TEST_SSH_PEM_KEY"  # type: ignore[union-attr]
    assert parsed.users[1].private_key_ksm_ref == "AbCdEf1234567890123456:privateKey"  # type: ignore[union-attr]

    # Non-secret redaction preserves notations
    redacted = redact({"private_key_env_ref": "TEST_SSH_PEM_KEY"})
    assert redacted["private_key_env_ref"] == "TEST_SSH_PEM_KEY"  # pragma: allowlist secret

    monkeypatch.setenv("TEST_SSH_PEM_KEY", "-----BEGIN KEY-----\nENV\n-----END KEY-----")
    resolver = CredentialResolver()
    monkeypatch.setattr(
        resolver,
        "resolve",
        lambda ref: (
            "-----BEGIN KEY-----\nENV\n-----END KEY-----"
            if getattr(ref, "var_name", None) == "TEST_SSH_PEM_KEY"
            else "-----BEGIN KEY-----\nKSM\n-----END KEY-----"
        ),
    )
    resolved = resolve_manifest_credentials(doc, resolver)
    assert resolved["users"][0]["private_pem_key"] == "-----BEGIN KEY-----\nENV\n-----END KEY-----"
    assert "private_key_env_ref" not in resolved["users"][0]
    assert resolved["users"][1]["private_pem_key"] == "-----BEGIN KEY-----\nKSM\n-----END KEY-----"
    assert "private_key_ksm_ref" not in resolved["users"][1]


# ── P7: Recursive subfolder discovery + Users SF inclusion ───────────────────


def test_p7_discover_traverses_nested_subfolders_and_users_sf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _bare_provider(monkeypatch)
    provider._folder_uid = "RES_SF"
    provider.last_resolved_folder_uid = "RES_SF"
    provider.last_resolved_users_folder_uid = "USR_SF"
    from tests.test_pam_scaffold_safety import _install_pam_discovery_scope, _node

    _install_pam_discovery_scope(
        monkeypatch,
        provider,
        [
            _node("RES_SF", "Resources", kind="shared_folder"),
            _node("USR_SF", "Users", kind="shared_folder"),
            _node("SUB_PROD", "Production", "RES_SF", "shared_folder_folder"),
            _node("SUB_LINUX", "Linux", "SUB_PROD", "shared_folder_folder"),
        ],
    )
    provider._keeper_params.folder_cache["SUB_PROD"].shared_folder_uid = "RES_SF"
    provider._keeper_params.folder_cache["SUB_LINUX"].shared_folder_uid = "RES_SF"

    def fake_run_cmd(args: list[str]) -> str:
        if args == ["ls", "RES_SF", "--format", "json"]:
            return json.dumps(
                [
                    {"type": "shared_folder_folder", "uid": "SUB_PROD", "name": "Production"},
                    {"type": "record", "uid": "REC_TOP", "name": "top-box"},
                ]
            )
        if args == ["ls", "SUB_PROD", "--format", "json"]:
            return json.dumps(
                [
                    {"type": "folder", "uid": "SUB_LINUX", "name": "Linux"},
                ]
            )
        if args == ["ls", "SUB_LINUX", "--format", "json"]:
            return json.dumps([{"type": "record", "uid": "REC_DEEP", "name": "deep-box"}])
        if args == ["ls", "USR_SF", "--format", "json"]:
            return json.dumps([{"type": "record", "uid": "REC_USER", "name": "svc-admin"}])
        if args == ["get", "REC_TOP", "--format", "json"]:
            return json.dumps(
                {
                    "record_uid": "REC_TOP",
                    "title": "top-box",
                    "type": "pamMachine",
                    "fields": [],
                    "custom": [],
                }
            )
        if args == ["get", "REC_DEEP", "--format", "json"]:
            return json.dumps(
                {
                    "record_uid": "REC_DEEP",
                    "title": "deep-box",
                    "type": "pamMachine",
                    "fields": [],
                    "custom": [],
                }
            )
        if args == ["get", "REC_USER", "--format", "json"]:
            return json.dumps(
                {
                    "record_uid": "REC_USER",
                    "title": "svc-admin",
                    "type": "pamUser",
                    "fields": [],
                    "custom": [],
                }
            )
        raise AssertionError(f"unexpected cmd: {args}")

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)
    live = provider.discover()
    uids = {r.keeper_uid for r in live}
    assert uids == {"REC_TOP", "REC_DEEP", "REC_USER"}


# ── P8: SecretStr-safe JSON serialization ────────────────────────────────────


def test_p8_secret_str_serialization_unmasks_for_extend_and_redacts_for_pilot() -> None:
    payload = {
        "pam_data": {
            "users": [
                {
                    "type": "pamUser",
                    "title": "svc-1",
                    "password": SecretStr("super-secret-pass"),
                    "private_pem_key": SecretStr("PEM-SECRET"),
                }
            ],
            "resources": [],
        }
    }
    extended = _payload_for_extend(
        payload,
        resources_folder_name="Proj - Resources",
        users_folder_name="Proj - Users",
    )
    got_pw = extended["pam_data"]["users"][0]["password"]
    assert got_pw == "super-secret-pass"  # pragma: allowlist secret  # pragma: allowlist secret
    assert extended["pam_data"]["users"][0]["private_pem_key"] == "PEM-SECRET"

    dumped_redacted = json.dumps(payload, default=_secret_str_redacted_default)
    assert "super-secret-pass" not in dumped_redacted
    assert "PEM-SECRET" not in dumped_redacted
    assert "[REDACTED]" in dumped_redacted


# ── P9: Preserve creation keeper_uid in _pilot_project_batch ─────────────────


def test_p9_pilot_project_batch_preserves_marker_verified_create_uid(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from tests.test_checkpoint import _p3a_r3_bind, _p3a_r3_marker, _p3a_r3_phases

    handler = pam_core_mod.PamCoreHandler.__new__(pam_core_mod.PamCoreHandler)
    expected = {"type": "pamMachine", "title": "created-box", "host": "10.1.2.3"}
    row = LiveRecord(
        "CREATED_UID_1",
        "created-box",
        "pamMachine",
        "FOLDER",
        expected,
        _p3a_r3_marker("res.created", "pamMachine"),
    )
    handler._discover = lambda: [row]
    handler._get_keeper_params = lambda: SimpleNamespace()
    handler._get_manifest_source = lambda: {
        "name": "probe",
        "users": [{"password": SecretStr("hidden-secret")}],
    }
    handler._journal_manifest_name = "probe"
    session = _p3a_r3_bind(handler, tmp_path, "keeper-pam:resources")

    change = Change(
        ChangeKind.CREATE,
        "res.created",
        "pamMachine",
        "created-box",
        after=expected,
    )
    outcomes: list[ApplyOutcome] = []
    plan = Plan("probe", [change], ["res.created"])

    from unittest.mock import patch

    with patch.object(
        pam_core_mod, "keeper_api_module", return_value=SimpleNamespace(sync_down=lambda _p: None)
    ):
        with _pilot_project_batch(handler, plan, [change], outcomes, dry_run=False):
            # Simulate outcome whose details hold marker-verified keeper_uid even if field is ""
            outcomes.append(
                ApplyOutcome(
                    uid_ref="res.created",
                    keeper_uid="",
                    action="create",
                    details={"marker_written": True, "keeper_uid": "CREATED_UID_1"},
                )
            )

    assert outcomes[0].keeper_uid == "CREATED_UID_1"
    assert outcomes[0].verification_state == "verified"
    assert _p3a_r3_phases(session) == ["intent", "returned", "verified"]


# ── P10: Suppress macOS Touch ID biometric prompt during headless login ──────


def test_p10_perform_commander_login_suppresses_and_restores_biometric(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.api as kc_api
    import keepercommander.biometric as kc_bio

    from keeper_manifest.auth import helper as auth_helper

    observed_during_login: list[bool] = []
    monkeypatch.setattr(kc_bio, "check_biometric_previously_used", lambda _user: True)

    def fake_login(params: Any, login_ui: Any = None) -> None:
        observed_during_login.append(kc_bio.check_biometric_previously_used(params.user))
        params.session_token = "SESSION_TOKEN_OK"

    monkeypatch.setattr(kc_api, "login", fake_login)

    params = auth_helper._perform_commander_login(
        "bot@example.com",
        "secret-pw",
        "",
        config_path="",
        server="keepersecurity.com",
    )
    assert params.session_token == "SESSION_TOKEN_OK"
    assert observed_during_login == [False]
    # Restored after login exits
    assert kc_bio.check_biometric_previously_used("bot@example.com") is True


# ── P11: Deduplicate reference_existing PAM config LiveRecords ───────────────


def test_p11_discover_deduplicates_reference_existing_pam_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest_src = {
        "version": "1",
        "name": "kcm-mirror",
        "gateways": [
            {
                "uid_ref": "gw.1",
                "name": "KCM GW1",
                "mode": "reference_existing",
                "keeper_uid": "GwUid12345678901234567",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "mode": "reference_existing",
                "title": "KCM Config 1",
                "keeper_uid": "CfgUid1234567890123456",
            }
        ],
    }
    provider = _bare_provider(monkeypatch, manifest_src)
    provider._folder_uid = "RES_SF"
    provider.last_resolved_folder_uid = "RES_SF"
    from tests.test_pam_scaffold_safety import _install_pam_discovery_scope, _node

    _install_pam_discovery_scope(
        monkeypatch, provider, [_node("RES_SF", "Resources", kind="shared_folder")]
    )
    monkeypatch.setattr(provider, "_run_cmd", lambda _args: json.dumps([]))
    monkeypatch.setattr(
        provider,
        "_resolve_reference_configuration",
        lambda _payload: {
            "gateway_name": "KCM GW1",
            "gateway_uid": "GwUid12345678901234567",
            "app_uid": "APP1",
            "config_uid": "CfgUid1234567890123456",
            "config_name": "KCM Config 1",
        },
    )

    live = provider.discover()
    cfg_records = [r for r in live if r.resource_type == "pam_configuration"]
    assert len(cfg_records) == 1
    assert cfg_records[0].keeper_uid == "CfgUid1234567890123456"

    # Must not raise CollisionError during diff
    manifest = Manifest.model_validate(manifest_src)
    changes = compute_diff(manifest, live, manifest_name="kcm-mirror")
    assert not [c for c in changes if c.kind is ChangeKind.CREATE]


# ── P13: record-update routed in-process ─────────────────────────────────────


def test_p13_record_update_is_in_process_vault_command() -> None:
    from keepercommander.commands.record_edit import RecordUpdateCommand

    assert "record-update" in _IN_PROCESS_VAULT_COMMANDS
    assert "record-update" in transport_helpers._IN_PROCESS_VAULT_COMMANDS
    cmd = transport_helpers._make_vault_command_instance("record-update")
    assert isinstance(cmd, RecordUpdateCommand)


# ── Speedup 1: In-memory discover() fast path ────────────────────────────────


def test_speedup_in_memory_discover_traverses_subfolders_without_record_rpc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _bare_provider(monkeypatch)
    provider._folder_uid = "RES_SF"
    provider.last_resolved_folder_uid = "RES_SF"
    provider.last_resolved_users_folder_uid = "USR_SF"

    marker_res = encode_marker(uid_ref="res.1", manifest="kcm-mirror", resource_type="pamMachine")
    rec_data = json.dumps(
        {
            "title": "linux-01",
            "type": "pamMachine",
            "fields": [{"type": "pamHostname", "value": [{"hostName": "10.0.0.1", "port": "22"}]}],
            "custom": [
                {"type": "text", "label": MARKER_FIELD_LABEL, "value": [json.dumps(marker_res)]}
            ],
        }
    ).encode("utf-8")
    usr_data = json.dumps(
        {
            "title": "root-user",
            "type": "pamUser",
            "fields": [{"type": "login", "value": ["root"]}],
            "custom": [],
        }
    ).encode("utf-8")

    fake_params = types.SimpleNamespace(
        record_cache={
            "REC_1": {"data_unencrypted": rec_data},
            "USR_1": {"data_unencrypted": usr_data},
        },
        subfolder_cache={
            "RES_SF": types.SimpleNamespace(parent_uid="", shared_folder_uid="RES_SF"),
            # Real Commander shape: top-level shared_folder_folder has parent_uid=None
            # and links to its root shared folder via shared_folder_uid.
            "SUB_1": types.SimpleNamespace(parent_uid=None, shared_folder_uid="RES_SF"),
            "SUB_2": types.SimpleNamespace(parent_uid="SUB_1", shared_folder_uid="RES_SF"),
            "USR_SF": types.SimpleNamespace(parent_uid="", shared_folder_uid="USR_SF"),
        },
        subfolder_record_cache={
            "RES_SF": set(),
            "SUB_1": set(),
            "SUB_2": {"REC_1"},
            "USR_SF": {"USR_1"},
        },
    )
    from tests.test_pam_scaffold_safety import _install_pam_discovery_scope, _node

    nodes = [
        _node("RES_SF", "Resources", kind="shared_folder"),
        _node("USR_SF", "Users", kind="shared_folder"),
        _node("SUB_1", "Production", kind="shared_folder_folder"),
        _node("SUB_2", "Linux", "SUB_1", "shared_folder_folder"),
    ]
    for node in nodes[2:]:
        node.shared_folder_uid = "RES_SF"
    _install_pam_discovery_scope(monkeypatch, provider, nodes, fake_params)
    # Keep default _run_cmd (do NOT monkeypatch provider._run_cmd), and assert fast-path runs
    # without invoking subprocess or transport.
    monkeypatch.setattr(provider, "_enrich_pam_user_rotation_settings", lambda _recs: None)
    monkeypatch.setattr(provider, "_enrich_pam_remote_browser_dag_options", lambda _recs: None)

    records = provider.discover()
    assert {r.keeper_uid for r in records} == {"REC_1", "USR_1"}
    rec_map = {r.keeper_uid: r for r in records}
    assert rec_map["REC_1"].folder_uid == "SUB_2"
    assert rec_map["REC_1"].marker is not None
    assert rec_map["REC_1"].marker["uid_ref"] == "res.1"


# ── Speedup 2: Skip redundant post-import tuning on CREATE ───────────────────


def test_speedup_skip_redundant_post_import_tuning_on_create_only() -> None:
    manifest = {
        "version": "1",
        "name": "kcm-mirror",
        "pam_configurations": [{"uid_ref": "cfg.1", "title": "Cfg 1"}],
        "users": [{"uid_ref": "usr.1", "type": "pamUser", "title": "svc-1"}],
        "resources": [
            {
                "uid_ref": "res.simple",
                "type": "pamMachine",
                "title": "simple-ssh",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {
                    "connection": {
                        "protocol": "ssh",
                        "port": 22,
                        "launch_credentials_uid_ref": "usr.1",
                    }
                },
            },
            {
                "uid_ref": "res.tuned",
                "type": "pamMachine",
                "title": "tuned-ssh",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {
                    "connection": {
                        "protocol": "ssh",
                        "port": 22,
                        "scrollback": 5000,
                        "launch_credentials_uid_ref": "usr.1",
                    }
                },
            },
        ],
    }
    live = [
        LiveRecord("CFG_UID", "Cfg 1", "pam_configuration", "F", {}, owned=True),
        LiveRecord("USR_UID", "svc-1", "pamUser", "F", {}, owned=True),
        LiveRecord("RES_SIMPLE_UID", "simple-ssh", "pamMachine", "F", {}, owned=True),
        LiveRecord("RES_TUNED_UID", "tuned-ssh", "pamMachine", "F", {}, owned=True),
    ]
    c_simple_create = Change(ChangeKind.CREATE, "res.simple", "pamMachine", "simple-ssh")
    c_tuned_create = Change(ChangeKind.CREATE, "res.tuned", "pamMachine", "tuned-ssh")
    c_simple_update = Change(
        ChangeKind.UPDATE, "res.simple", "pamMachine", "simple-ssh", keeper_uid="RES_SIMPLE_UID"
    )
    plan = Plan("kcm-mirror", [c_simple_create, c_tuned_create], ["res.simple", "res.tuned"])

    argvs_create = _resolve_post_import_tuning_argvs(
        manifest, plan=plan, live_records=live, changes=[c_simple_create, c_tuned_create]
    )
    assert "res.simple" not in argvs_create
    assert "res.tuned" in argvs_create

    argvs_update = _resolve_post_import_tuning_argvs(
        manifest, plan=plan, live_records=live, changes=[c_simple_update]
    )
    assert "res.simple" in argvs_update


# ── Speedup 3a: Chunked adaptive-paced pam project extend + 403 retry ────────


def test_speedup_chunked_pam_project_extend_with_throttle_retry(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    provider = _bare_provider(monkeypatch)
    handler = provider._pam_core_handler()

    seen_payloads: list[dict[str, Any]] = []
    attempts = {"count": 0}
    sleeps: list[float] = []

    monkeypatch.setattr(pam_core_mod.time, "sleep", lambda s: sleeps.append(s))

    def fake_run_cmd(args: list[str]) -> str:
        attempts["count"] += 1
        file_idx = args.index("--file") + 1
        data = json.loads(Path(args[file_idx]).read_text(encoding="utf-8"))
        if attempts["count"] == 2:
            raise CapabilityError(reason="HTTP 403 rate limit exceeded")
        seen_payloads.append(data)
        return ""

    handler._run_cmd = fake_run_cmd  # type: ignore[method-assign]

    users = [{"type": "pamUser", "title": f"u-{i}"} for i in range(60)]
    resources = [{"type": "pamMachine", "title": f"r-{i}"} for i in range(25)]

    handler._run_chunked_pam_project_extend(
        base_cmd=["pam", "project", "extend", "--config", "Cfg", "--file"],
        trailing_args=["--resources-folder", "RES_UID", "--users-folder", "USR_UID"],
        users=users,
        resources=resources,
        secure_dir=str(tmp_path),
        resource_batch_size=10,
        users_batch_size=50,
    )

    # 2 user chunks (50, 10) + 3 resource chunks (10, 10, 5) = 5 successful chunks (+1 retried attempt)
    assert len(seen_payloads) == 5
    assert [len(p["pam_data"]["users"]) for p in seen_payloads[:2]] == [50, 10]
    assert [len(p["pam_data"]["resources"]) for p in seen_payloads[2:]] == [10, 10, 5]
    assert sleeps == [2.0]


# ── Speedup 3b: Batched write_markers_batch ──────────────────────────────────


@pytest.mark.parametrize("ownership", ["owned", "foreign", "missing"])
def test_speedup_write_markers_batch_chunks_updates_into_100_per_rpc(
    monkeypatch: pytest.MonkeyPatch,
    ownership: str,
) -> None:
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander import utils as kc_utils
    from keepercommander import vault as kc_vault
    from keepercommander.params import RecordOwner
    from keepercommander.proto import record_pb2

    records_by_uid: dict[str, kc_vault.TypedRecord] = {}
    items: list[tuple[str, dict[str, Any]]] = []
    for i in range(250):
        uid = kc_utils.base64_url_encode(f"rec-{i:012d}".encode())
        rec = kc_vault.TypedRecord()
        rec.record_uid = uid
        rec.record_key = b"0" * 32
        rec.type_name = "pamMachine"
        rec.title = f"box-{i}"
        rec.revision = 1
        rec.fields = []
        rec.custom = []
        records_by_uid[uid] = rec
        items.append(
            (uid, encode_marker(uid_ref=f"res.{i}", manifest="m", resource_type="pamMachine"))
        )

    fake_params = types.SimpleNamespace(
        account_uid="signed-in-account",
        record_cache={},
        record_owner_cache={},
        enterprise_ec_key=None,
        forbid_rsa=False,
    )
    server_owners = {
        uid: RecordOwner(owner=True, account_uid="signed-in-account") for uid in records_by_uid
    }
    last_uid = items[-1][0]
    if ownership == "foreign":
        # Account UID can be synthesized to self; the native owner flag cannot.
        server_owners[last_uid] = RecordOwner(owner=False, account_uid="signed-in-account")
    elif ownership == "missing":
        del server_owners[last_uid]
    sync_calls = {"count": 0}
    rpc_batch_sizes: list[int] = []

    def sync_down(active: Any) -> None:
        assert active is fake_params
        sync_calls["count"] += 1
        active.record_owner_cache = dict(server_owners)

    monkeypatch.setattr(kc_api, "sync_down", sync_down)
    monkeypatch.setattr(
        kc_vault.KeeperRecord, "load", staticmethod(lambda _p, uid: records_by_uid[uid])
    )
    monkeypatch.setattr(kc_rm, "attach_security_data", lambda _p, _r, ru: ru)
    monkeypatch.setattr(kc_rm, "_sync_cached_record", lambda *_a, **_kw: None)

    def fake_communicate_rest(_p: Any, rq: Any, endpoint: str, rs_type: Any = None) -> Any:
        assert endpoint == "vault/records_update"
        rpc_batch_sizes.append(len(rq.records))
        rs = record_pb2.RecordsModifyResponse()
        rs.revision = 2
        for ru in rq.records:
            entry = rs.records.add()
            entry.record_uid = ru.record_uid
            entry.status = record_pb2.RS_SUCCESS
        return rs

    monkeypatch.setattr(kc_api, "communicate_rest", fake_communicate_rest)

    handler = VaultHandler.for_marker_writes(
        get_keeper_params=lambda: fake_params,
        with_keeper_session_refresh=lambda fn: fn(),
        get_manifest_name=lambda: "m",
    )
    if ownership != "owned":
        with pytest.raises(CapabilityError, match="native ownership is unverified"):
            handler.write_markers_batch(items, chunk_size=100)
        assert sync_calls["count"] == 1
        assert rpc_batch_sizes == []
        assert all(not record.custom for record in records_by_uid.values())
        return

    written = handler.write_markers_batch(items, chunk_size=100)

    assert len(written) == 250
    assert all(written.values())
    assert rpc_batch_sizes == [100, 100, 50]
    assert sync_calls["count"] == 2  # initial + final only (not 250!)
    # Verify marker embedded on loaded record
    sample_rec = next(iter(records_by_uid.values()))
    marker_field = next(f for f in sample_rec.custom if f.label == MARKER_FIELD_LABEL)
    decoded = decode_marker(marker_field.value[0])
    assert decoded is not None and decoded["manifest"] == "m"


@pytest.mark.parametrize(
    ("bad_mode", "match"),
    [
        ("empty", "missing status entry"),
        ("partial", "missing status entry"),
        ("duplicate", "duplicate status entry"),
        ("unexpected", "unexpected status entry"),
        ("failed_status", "batched ownership marker update failed"),
    ],
)
def test_c358_write_markers_batch_rejects_incomplete_or_mismatched_status(
    monkeypatch: pytest.MonkeyPatch,
    bad_mode: str,
    match: str,
) -> None:
    """C358: require an exact 1:1 RS_SUCCESS response entry per UID before recording success."""
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander import utils as kc_utils
    from keepercommander import vault as kc_vault
    from keepercommander.params import RecordOwner
    from keepercommander.proto import record_pb2

    uids = [kc_utils.base64_url_encode(f"c358-{i:011d}".encode()) for i in range(2)]
    extra_uid = kc_utils.base64_url_encode(b"c358-extra-00001")
    records_by_uid: dict[str, kc_vault.TypedRecord] = {}
    items: list[tuple[str, dict[str, Any]]] = []
    for i, uid in enumerate(uids):
        rec = kc_vault.TypedRecord()
        rec.record_uid = uid
        rec.record_key = b"0" * 32
        rec.type_name = "pamMachine"
        rec.title = f"box-{i}"
        rec.revision = 1
        rec.fields = []
        rec.custom = []
        records_by_uid[uid] = rec
        items.append(
            (uid, encode_marker(uid_ref=f"res.{i}", manifest="m", resource_type="pamMachine"))
        )

    fake_params = types.SimpleNamespace(
        account_uid="signed-in-account",
        record_cache={},
        record_owner_cache={
            uid: RecordOwner(owner=True, account_uid="signed-in-account") for uid in uids
        },
        enterprise_ec_key=None,
        forbid_rsa=False,
    )
    synced_uids: list[str] = []

    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(
        kc_vault.KeeperRecord, "load", staticmethod(lambda _p, uid: records_by_uid[uid])
    )
    monkeypatch.setattr(kc_rm, "attach_security_data", lambda _p, _r, ru: ru)
    monkeypatch.setattr(
        kc_rm, "_sync_cached_record", lambda _p, uid, *_a, **_kw: synced_uids.append(uid)
    )

    def fake_communicate_rest(_p: Any, rq: Any, endpoint: str, rs_type: Any = None) -> Any:
        assert endpoint == "vault/records_update"
        rs = record_pb2.RecordsModifyResponse()
        rs.revision = 2
        if bad_mode == "empty":
            return rs
        if bad_mode == "partial":
            e0 = rs.records.add()
            e0.record_uid = rq.records[0].record_uid
            e0.status = record_pb2.RS_SUCCESS
            return rs
        if bad_mode == "duplicate":
            for _ in range(2):
                e = rs.records.add()
                e.record_uid = rq.records[0].record_uid
                e.status = record_pb2.RS_SUCCESS
            return rs
        if bad_mode == "unexpected":
            for ru in rq.records:
                e = rs.records.add()
                e.record_uid = ru.record_uid
                e.status = record_pb2.RS_SUCCESS
            ex = rs.records.add()
            ex.record_uid = kc_utils.base64_url_decode(extra_uid)
            ex.status = record_pb2.RS_SUCCESS
            return rs
        # failed_status
        e0 = rs.records.add()
        e0.record_uid = rq.records[0].record_uid
        e0.status = record_pb2.RS_SUCCESS
        e1 = rs.records.add()
        e1.record_uid = rq.records[1].record_uid
        e1.status = record_pb2.RS_ACCESS_DENIED
        return rs

    monkeypatch.setattr(kc_api, "communicate_rest", fake_communicate_rest)

    handler = VaultHandler.for_marker_writes(
        get_keeper_params=lambda: fake_params,
        with_keeper_session_refresh=lambda fn: fn(),
        get_manifest_name=lambda: "m",
    )
    with pytest.raises(CapabilityError, match=match):
        handler.write_markers_batch(items, chunk_size=10)
    assert synced_uids == []
    assert all(rec.revision == 1 for rec in records_by_uid.values())


@pytest.mark.parametrize(
    ("bad_mode", "match"),
    [
        ("empty", "missing status entry"),
        ("partial", "missing status entry"),
        ("duplicate", "duplicate status entry"),
        ("unexpected", "unexpected status entry"),
        ("failed_status", "fast-batch records_add failed"),
    ],
)
def test_c360_flush_records_add_rejects_incomplete_or_mismatched_status(
    bad_mode: str,
    match: str,
) -> None:
    """C360 sibling of C358: require exact 1:1 RS_SUCCESS response entries in _flush_records_add."""
    from keepercommander import utils as kc_utils
    from keepercommander.proto import record_pb2

    from keeper_manifest.providers._commander.pam_fast_batch import _flush_records_add

    uids = [kc_utils.base64_url_encode(f"c360-{i:011d}".encode()) for i in range(2)]
    extra_uid = kc_utils.base64_url_encode(b"c360-extra-00001")
    recs = [
        (f"res.{i}", types.SimpleNamespace(record_uid=uid), "FLD_00000000000000000Q")
        for i, uid in enumerate(uids)
    ]

    class _FakeReq:
        def __init__(self) -> None:
            self.records: list[Any] = []

    fake_rm = types.SimpleNamespace(
        get_records_add_request=lambda _p: _FakeReq(),
        add_record_to_folder=lambda _p, rec, folder_uid, pb_only=True: types.SimpleNamespace(
            record_uid=kc_utils.base64_url_decode(rec.record_uid)
        ),
    )

    def _communicate_rest(_p: Any, rq: Any, endpoint: str, rs_type: Any = None) -> Any:
        assert endpoint == "vault/records_add"
        rs = record_pb2.RecordsModifyResponse()
        if bad_mode == "empty":
            return rs
        if bad_mode == "partial":
            e0 = rs.records.add()
            e0.record_uid = rq.records[0].record_uid
            e0.status = record_pb2.RS_SUCCESS
            return rs
        if bad_mode == "duplicate":
            for _ in range(2):
                e = rs.records.add()
                e.record_uid = rq.records[0].record_uid
                e.status = record_pb2.RS_SUCCESS
            return rs
        if bad_mode == "unexpected":
            for pb in rq.records:
                e = rs.records.add()
                e.record_uid = pb.record_uid
                e.status = record_pb2.RS_SUCCESS
            ex = rs.records.add()
            ex.record_uid = kc_utils.base64_url_decode(extra_uid)
            ex.status = record_pb2.RS_SUCCESS
            return rs
        e0 = rs.records.add()
        e0.record_uid = rq.records[0].record_uid
        e0.status = record_pb2.RS_SUCCESS
        e1 = rs.records.add()
        e1.record_uid = rq.records[1].record_uid
        e1.status = record_pb2.RS_ACCESS_DENIED
        return rs

    fake_api = types.SimpleNamespace(communicate_rest=_communicate_rest)

    with pytest.raises(CapabilityError, match=match):
        _flush_records_add(
            types.SimpleNamespace(),
            recs,
            api=fake_api,
            record_management=fake_rm,
            utils=kc_utils,
            record_pb2=record_pb2,
            chunk_size=10,
        )


# ── Speedup 4: Native Fast Batch Engine (KEEPER_MANIFEST_PAM_FAST_BATCH=1) ───


def test_speedup_apply_pam_fast_batch_embeds_markers_and_single_dag_save(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander import utils as kc_utils
    from keepercommander.proto import record_pb2

    monkeypatch.setenv("KEEPER_MANIFEST_PAM_FAST_BATCH", "1")
    assert is_pam_fast_batch_enabled() is True

    fake_params = types.SimpleNamespace(
        data_key=b"k" * 32,
        folder_cache={},
        shared_folder_cache={},
        record_cache={},
        enterprise_ec_key=None,
        environment_variables={},
        forbid_rsa=False,
    )

    add_rpcs: list[int] = []
    created_records: list[Any] = []
    orig_add = kc_rm.add_record_to_folder

    def fake_add(
        params: Any, record: Any, folder_uid: str | None = None, pb_only: bool = False
    ) -> Any:
        created_records.append((folder_uid, record))
        return orig_add(params, record, folder_uid=folder_uid, pb_only=pb_only)

    def fake_comm_rest(_p: Any, rq: Any, endpoint: str, rs_type: Any = None) -> Any:
        assert endpoint == "vault/records_add"
        add_rpcs.append(len(rq.records))
        rs = record_pb2.RecordsModifyResponse()
        rs.revision = 1
        for rec_add in rq.records:
            uid_str = kc_utils.base64_url_encode(rec_add.record_uid)
            _p.record_cache[uid_str] = {"record_uid": uid_str}
            entry = rs.records.add()
            entry.record_uid = rec_add.record_uid
            entry.status = record_pb2.RS_SUCCESS
        return rs

    dag_saves = {"count": 0}
    dag_edges: list[tuple[str, str]] = []

    class FakeVertex:
        def __init__(self, uid: str) -> None:
            self.uid = uid
            self.links: set[str] = set()

        def has(self, other: FakeVertex, _edge_type: Any) -> bool:
            return other.uid in self.links

        def belongs_to(self, parent: FakeVertex, _edge_type: Any) -> None:
            parent.links.add(self.uid)
            dag_edges.append((self.uid, parent.uid))

    class FakeLinkingDag:
        def __init__(self) -> None:
            self.vertices: dict[str, FakeVertex] = {}

        def get_vertex(self, uid: str) -> FakeVertex | None:
            return self.vertices.get(uid)

        def add_vertex(self, uid: str) -> FakeVertex:
            v = FakeVertex(uid)
            self.vertices[uid] = v
            return v

        def save(self) -> None:
            dag_saves["count"] += 1

    class FakeTunnelDAG:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.linking_dag = FakeLinkingDag()

    import keeper_manifest.providers._commander.pam_fast_batch as fb_mod

    monkeypatch.setattr(kc_rm, "add_record_to_folder", fake_add)
    monkeypatch.setattr(kc_api, "communicate_rest", fake_comm_rest)
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(fb_mod, "tunnel_dag_class", lambda: FakeTunnelDAG)
    monkeypatch.setattr(fb_mod, "tunnel_get_keeper_tokens", lambda: lambda _p: (b"s", b"t", b"k"))

    manifest = {
        "version": "1",
        "name": "kcm-mirror",
        "users": [
            {
                "uid_ref": "usr.1",
                "type": "pamUser",
                "title": "svc-1",
                "login": "sa",
                "password": SecretStr("pw1"),
            },
        ],
        "resources": [
            {
                "uid_ref": "res.db1",
                "type": "pamDatabase",
                "title": "mssql-01",
                "host": "10.0.0.5",
                "port": 1433,
                "pam_settings": {
                    "connection": {
                        "protocol": "mssql",
                        "port": 1433,
                        "launch_credentials_uid_ref": "usr.1",
                    }
                },
            },
            {
                "uid_ref": "res.box2",
                "type": "pamMachine",
                "title": "linux-02",
                "host": "10.0.0.6",
                "port": 22,
                "pam_settings": {"connection": {"protocol": "ssh", "port": 22}},
            },
        ],
    }

    summary = apply_pam_fast_batch(
        fake_params,
        manifest,
        manifest_name="kcm-mirror",
        config_uid="CFG_UID_FAST",
        resources_folder_uid=kc_utils.base64_url_encode(b"res-folder-12345"),
        users_folder_uid=kc_utils.base64_url_encode(b"usr-folder-12345"),
        timestamp="2026-11-21T10:00:00Z",
    )

    assert summary["users_created"] == 1
    assert summary["resources_created"] == 2
    assert summary["rpc_batches"] == 2  # 1 user batch + 1 resource batch
    assert summary["dag_linked"] == 2
    assert summary["markers_embedded"] is True
    assert dag_saves["count"] == 1  # Single DAG commit for all resources!
    assert add_rpcs == [1, 2]
    # Verify markers embedded directly on created TypedRecords & mssql mapped to sql-server
    assert len(created_records) == 3
    for _folder_uid, rec in created_records:
        assert any(f.label == MARKER_FIELD_LABEL for f in rec.custom)
    db_rec = next(rec for _f, rec in created_records if rec.title == "mssql-01")
    ps_field = next(f for f in db_rec.fields if f.type == "pamSettings")
    assert ps_field.value[0]["connection"]["protocol"] == "sql-server"


# ── P3 + Schema Parity: Native subfolder_path, keeper_uid, autofill_targets ──


def test_p3_schema_and_model_parity_with_rust() -> None:
    doc = {
        "version": "1",
        "name": "rust-parity-manifest",
        "shared_folders": {
            "resources": {
                "uid_ref": "sf.res",
                "keeper_uid": "ResSfKeeperUid12345678",
                "name": "Parity - Resources",
                "subfolder_path": "Default/Servers",
            },
            "users": {
                "uid_ref": "sf.usr",
                "keeper_uid": "UsrSfKeeperUid12345678",
                "name": "Parity - Users",
                "subfolder_path": "ServiceAccounts",
            },
        },
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "mode": "reference_existing",
                "title": "Parity Config",
                "keeper_uid": "CfgKeeperUid1234567890",
            }
        ],
        "users": [
            {
                "uid_ref": "usr.ssh",
                "type": "pamUser",
                "title": "ssh-bot",
                "login": "ubuntu",
                "subfolder_path": "SSH/Prod",
                "private_pem_key_env_ref": "SSH_PEM_VAR",
            }
        ],
        "resources": [
            {
                "uid_ref": "res.linux",
                "type": "pamMachine",
                "title": "linux-prod-01",
                "host": "10.1.0.10",
                "port": 22,
                "subfolder_path": "Prod/Linux",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {
                    "connection": {
                        "protocol": "ssh",
                        "port": 22,
                        "launch_credentials_uid_ref": "usr.ssh",
                    }
                },
            },
            {
                "uid_ref": "res.rbi",
                "type": "pamRemoteBrowser",
                "title": "admin-portal",
                "url": "https://portal.example.com",
                "subfolder_path": "Web/Consoles",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {
                    "connection": {
                        "protocol": "http",
                        "autofill_credentials_uid_ref": "usr.ssh",
                        "autofill_targets": [
                            {"selector": "#username", "field": "login"},
                            "password:#pass",
                        ],
                        "ignore_server_cert": True,
                    }
                },
            },
        ],
    }

    assert validate_manifest(doc) == "pam-environment.v1"
    parsed = Manifest.model_validate(doc)
    assert parsed.shared_folders is not None
    assert parsed.shared_folders.resources is not None
    assert parsed.shared_folders.resources.keeper_uid == "ResSfKeeperUid12345678"
    assert parsed.shared_folders.resources.subfolder_path == "Default/Servers"
    assert parsed.users[0].subfolder_path == "SSH/Prod"  # type: ignore[union-attr]
    assert parsed.resources[0].subfolder_path == "Prod/Linux"
    assert parsed.resources[1].subfolder_path == "Web/Consoles"
    # Structured object autofill_targets canonically serialized without Python repr quotes
    rbi_targets = parsed.resources[1].pam_settings.connection.autofill_targets  # type: ignore[union-attr]
    assert rbi_targets == ['{"field":"login","selector":"#username"}', "password:#pass"]

    # Re-plan against live records (where Commander get omits subfolder_path) produces 0 drift
    live = [
        LiveRecord(
            "USR_UID_1",
            "ssh-bot",
            "pamUser",
            "SUB_SSH_PROD",
            {"type": "pamUser", "title": "ssh-bot", "login": "ubuntu"},
            encode_marker(
                uid_ref="usr.ssh", manifest="rust-parity-manifest", resource_type="pamUser"
            ),
        ),
        LiveRecord(
            "RES_UID_1",
            "linux-prod-01",
            "pamMachine",
            "SUB_PROD_LINUX",
            {"type": "pamMachine", "title": "linux-prod-01", "host": "10.1.0.10", "port": 22},
            encode_marker(
                uid_ref="res.linux", manifest="rust-parity-manifest", resource_type="pamMachine"
            ),
        ),
        LiveRecord(
            "RES_UID_2",
            "admin-portal",
            "pamRemoteBrowser",
            "SUB_WEB_CONSOLES",
            {
                "type": "pamRemoteBrowser",
                "title": "admin-portal",
                "url": "https://portal.example.com",
            },
            encode_marker(
                uid_ref="res.rbi",
                manifest="rust-parity-manifest",
                resource_type="pamRemoteBrowser",
            ),
        ),
    ]
    changes = compute_diff(parsed, live, manifest_name="rust-parity-manifest")
    assert all(c.kind is ChangeKind.NOOP for c in changes)


def test_p3_payload_for_extend_composes_subfolder_path_and_escapes_root_slash() -> None:
    payload = {
        "shared_folder_resources": {"subfolder_path": "Default/Tier"},
        "shared_folder_users": {},
        "pam_data": {
            "users": [
                {"type": "pamUser", "title": "u1", "subfolder_path": "/Prod/SSH/"},
                {"type": "pamUser", "title": "u2"},
            ],
            "resources": [
                {"type": "pamMachine", "title": "m1", "subfolder_path": "Prod/Linux"},
                {"type": "pamMachine", "title": "m2"},
            ],
        },
    }
    ext = _payload_for_extend(
        payload,
        resources_folder_name="OT/Lab - Resources",
        users_folder_name="OT/Lab - Users",
    )
    res = ext["pam_data"]["resources"]
    usrs = ext["pam_data"]["users"]
    # Literal '/' in root SF name escaped as '//' when subfolder_path is set
    assert res[0]["folder_path"] == "OT//Lab - Resources/Prod/Linux"
    assert "subfolder_path" not in res[0]
    # Inherits shared_folder_resources.subfolder_path
    assert res[1]["folder_path"] == "OT//Lab - Resources/Default/Tier"
    assert usrs[0]["folder_path"] == "OT//Lab - Users/Prod/SSH"
    assert "subfolder_path" not in usrs[0]
    # No subfolder_path on user with '/' in root SF name -> preserves autodetect suppression
    assert "folder_path" not in usrs[1]


def test_p3_fast_batch_creates_nested_subfolders_and_respects_create_uid_refs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as kc_api
    from keepercommander import record_management as kc_rm
    from keepercommander import utils as kc_utils
    from keepercommander.proto import record_pb2

    res_sf_uid = kc_utils.base64_url_encode(b"res-sf-123456789")
    usr_sf_uid = kc_utils.base64_url_encode(b"usr-sf-123456789")
    fake_params = types.SimpleNamespace(
        data_key=b"k" * 32,
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={
            res_sf_uid: {"shared_folder_key_unencrypted": b"r" * 32},
            usr_sf_uid: {"shared_folder_key_unencrypted": b"u" * 32},
        },
        record_cache={},
        enterprise_ec_key=None,
        environment_variables={},
        forbid_rsa=False,
    )

    folder_add_reqs: list[dict[str, Any]] = []
    uid_counter = {"n": 0}

    def fake_gen_uid() -> str:
        uid_counter["n"] += 1
        return kc_utils.base64_url_encode(f"subf-{uid_counter['n']:011d}".encode())

    def fake_comm(_p: Any, req: dict[str, Any]) -> dict[str, Any]:
        folder_add_reqs.append(req)
        return {"result": "success"}

    created_pairs: list[tuple[str | None, Any]] = []
    orig_add = kc_rm.add_record_to_folder

    def fake_add(
        params: Any, record: Any, folder_uid: str | None = None, pb_only: bool = False
    ) -> Any:
        created_pairs.append((folder_uid, record))
        return orig_add(params, record, folder_uid=folder_uid, pb_only=pb_only)

    def fake_comm_rest(_p: Any, rq: Any, endpoint: str, rs_type: Any = None) -> Any:
        rs = record_pb2.RecordsModifyResponse()
        rs.revision = 1
        for rec_add in rq.records:
            uid_str = kc_utils.base64_url_encode(rec_add.record_uid)
            _p.record_cache[uid_str] = {"record_uid": uid_str}
            entry = rs.records.add()
            entry.record_uid = rec_add.record_uid
            entry.status = record_pb2.RS_SUCCESS
        return rs

    monkeypatch.setattr(kc_api, "generate_record_uid", fake_gen_uid)
    monkeypatch.setattr(kc_api, "communicate", fake_comm)
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(kc_rm, "add_record_to_folder", fake_add)
    monkeypatch.setattr(kc_api, "communicate_rest", fake_comm_rest)

    import keeper_manifest.providers._commander.pam_fast_batch as fb_mod

    monkeypatch.setattr(fb_mod, "tunnel_dag_class", lambda: types.SimpleNamespace)
    monkeypatch.setattr(fb_mod, "tunnel_get_keeper_tokens", lambda: lambda _p: (b"s", b"t", b"k"))

    manifest = {
        "version": "1",
        "name": "sub-test",
        "users": [
            {"uid_ref": "usr.existing", "type": "pamUser", "title": "existing-u", "login": "old"},
            {
                "uid_ref": "usr.new",
                "type": "pamUser",
                "title": "new-u",
                "login": "new",
                "subfolder_path": "TeamA",
            },
        ],
        "resources": [
            {
                "uid_ref": "res.noop",
                "type": "pamMachine",
                "title": "already-there",
                "host": "10.0.0.1",
            },
            {
                "uid_ref": "res.new",
                "type": "pamMachine",
                "title": "win-rdp",
                "host": "10.0.0.2",
                "port": 3389,
                "subfolder_path": "Prod/Windows",
                "pam_settings": {
                    "connection": {
                        "protocol": "rdp",
                        "port": 3389,
                        "ignore_server_cert": True,
                        "launch_credentials_uid_ref": "usr.existing",
                    }
                },
            },
        ],
    }

    summary = apply_pam_fast_batch(
        fake_params,
        manifest,
        manifest_name="sub-test",
        config_uid="",
        resources_folder_uid=res_sf_uid,
        users_folder_uid=usr_sf_uid,
        timestamp="2026-11-21T12:00:00Z",
        create_uid_refs={"usr.new", "res.new"},
        existing_user_uids_by_ref={"usr.existing": "EXISTING_USER_UID"},
    )

    # Audit fix: only CREATE uid_refs created; NOOP entries skipped!
    assert summary["users_created"] == 1
    assert summary["resources_created"] == 1
    assert set(summary["created_uids_by_ref"]) == {"usr.new", "res.new"}
    # 3 subfolder_add calls: TeamA, Prod, Prod/Windows
    assert len(folder_add_reqs) == 3
    assert all(r["folder_type"] == "shared_folder_folder" for r in folder_add_reqs)
    # Prod/Windows sets parent_uid = Prod's uid
    prod_uid = folder_add_reqs[1]["folder_uid"]
    win_uid = folder_add_reqs[2]["folder_uid"]
    assert folder_add_reqs[2]["parent_uid"] == prod_uid
    # Resource placed directly in leaf subfolder UID & RDP ignoreCert + launchRecordUid resolved
    res_folder_used, res_rec = next((f, r) for f, r in created_pairs if r.title == "win-rdp")
    assert res_folder_used == win_uid
    ps = next(f for f in res_rec.fields if f.type == "pamSettings").value[0]["connection"]
    assert ps["ignoreCert"] is True
    assert ps["launchRecordUid"] == "EXISTING_USER_UID"


# ── P6: Cross-folder duplicate title disambiguation on post-extend marker ────


def test_p6_disambiguate_post_apply_matches_by_marker_folder_and_unmarked() -> None:
    from keeper_manifest.providers._commander_handlers.pam_core import (
        _disambiguate_post_apply_matches,
    )

    m_a = LiveRecord(
        "UID_A",
        "db-primary",
        "pamDatabase",
        "FOLDER_A",
        {},
        encode_marker(uid_ref="res.db-a", manifest="m", resource_type="pamDatabase"),
    )
    m_b = LiveRecord("UID_B", "db-primary", "pamDatabase", "FOLDER_B", {}, None)
    change_b = Change(ChangeKind.CREATE, "res.db-b", "pamDatabase", "db-primary")
    change_a = Change(ChangeKind.UPDATE, "res.db-a", "pamDatabase", "db-primary")

    # (a) Marker uid_ref match wins immediately
    assert _disambiguate_post_apply_matches([m_a, m_b], change=change_a) == [m_a]
    # (b) Target folder_uid disambiguates cross-folder duplicates even when both unmarked
    m_a_unmarked = LiveRecord("UID_A", "db-primary", "pamDatabase", "FOLDER_A", {}, None)
    assert _disambiguate_post_apply_matches(
        [m_a_unmarked, m_b], change=change_b, expected_folder_uid="FOLDER_B"
    ) == [m_b]
    # (c) Single unmarked newly created record disambiguated when sibling has another uid_ref marker
    assert _disambiguate_post_apply_matches([m_a, m_b], change=change_b) == [m_b]
    # Strict safety preserved: 2 unmarked records in same folder remain ambiguous -> CollisionError
    m_b_same_folder = LiveRecord("UID_B", "db-primary", "pamDatabase", "FOLDER_A", {}, None)
    assert (
        len(
            _disambiguate_post_apply_matches(
                [m_a_unmarked, m_b_same_folder], change=change_b, expected_folder_uid="FOLDER_A"
            )
        )
        == 2
    )


# ── P12: Safe retry handling for pre-marker records ──────────────────────────


def test_p12_pre_marker_retry_recovers_owned_intent_without_weakening_conflict_safety() -> None:
    doc = {
        "version": "1",
        "name": "retry-safety",
        "resources": [
            {
                "uid_ref": "res.partial",
                "type": "pamMachine",
                "title": "partial-box",
                "host": "10.0.0.1",
            },
            {
                "uid_ref": "res.unmanaged",
                "type": "pamMachine",
                "title": "legacy-box",
                "host": "10.0.0.2",
            },
        ],
    }
    manifest = Manifest.model_validate(doc)
    live = [
        LiveRecord(
            "UID_PARTIAL", "partial-box", "pamMachine", "F1", {"title": "partial-box"}, None
        ),
        LiveRecord("UID_LEGACY", "legacy-box", "pamMachine", "F1", {"title": "legacy-box"}, None),
    ]

    # Without pre_marker_uid_refs, BOTH unmarked records trigger strict CONFLICT
    strict_changes = {
        c.uid_ref: c for c in compute_diff(manifest, live, manifest_name="retry-safety")
    }
    assert strict_changes["res.partial"].kind is ChangeKind.CONFLICT
    assert strict_changes["res.unmanaged"].kind is ChangeKind.CONFLICT

    # With pre_marker_uid_refs={"res.partial"}, ONLY res.partial recovers as UPDATE;
    # unrelated unmanaged record stays strictly protected as CONFLICT!
    retry_changes = {
        c.uid_ref: c
        for c in compute_diff(
            manifest,
            live,
            manifest_name="retry-safety",
            pre_marker_uid_refs={"res.partial"},
        )
    }
    assert retry_changes["res.partial"].kind is ChangeKind.UPDATE
    assert retry_changes["res.partial"].keeper_uid == "UID_PARTIAL"
    assert "incomplete apply" in (retry_changes["res.partial"].reason or "")
    assert retry_changes["res.unmanaged"].kind is ChangeKind.CONFLICT
    assert "unmanaged record with matching title" in (retry_changes["res.unmanaged"].reason or "")


def test_live_dogfood_regressions_port_type_db_field_and_rbi_uid_ref() -> None:
    from keeper_manifest.providers._commander_cli_helpers import _record_from_get

    # Unlabeled databaseType typed field must still map to canonical database_type
    db_live = _record_from_get(
        {
            "record_uid": "DB_UID_1",
            "title": "mssql-01",
            "type": "pamDatabase",
            "fields": [
                {"type": "pamHostname", "value": [{"hostName": "10.0.0.5", "port": "1433"}]},
                {"type": "databaseType", "label": "", "value": ["mssql"]},
            ],
            "custom": [
                {
                    "type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": [
                        json.dumps(
                            encode_marker(
                                uid_ref="res.db", manifest="live-reg", resource_type="pamDatabase"
                            )
                        )
                    ],
                }
            ],
        },
        listing_entry={"uid": "DB_UID_1", "folder_uid": "F1"},
    )
    assert db_live is not None
    assert db_live.payload["database_type"] == "mssql"
    assert db_live.payload["port"] == "1433"

    rbi_live = _record_from_get(
        {
            "record_uid": "RBI_UID_1",
            "title": "portal",
            "type": "pamRemoteBrowser",
            "fields": [
                {"type": "url", "label": "rbiUrl", "value": ["https://portal.example"]},
                {
                    "type": "pamRemoteBrowserSettings",
                    "value": [
                        {
                            "connection": {
                                "protocol": "http",
                                "httpCredentialsUid": "USR_UID_LIVE",
                                "ignoreInitialSslCert": True,
                            }
                        }
                    ],
                },
            ],
            "custom": [
                {
                    "type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": [
                        json.dumps(
                            encode_marker(
                                uid_ref="res.rbi",
                                manifest="live-reg",
                                resource_type="pamRemoteBrowser",
                            )
                        )
                    ],
                }
            ],
        },
        listing_entry={"uid": "RBI_UID_1", "folder_uid": "F2"},
    )
    assert rbi_live is not None

    usr_live = LiveRecord(
        "USR_UID_LIVE",
        "web-admin",
        "pamUser",
        "FU",
        {"type": "pamUser", "title": "web-admin", "login": "admin"},
        encode_marker(uid_ref="usr.web", manifest="live-reg", resource_type="pamUser"),
    )

    manifest = Manifest.model_validate(
        {
            "version": "1",
            "name": "live-reg",
            "users": [
                {"uid_ref": "usr.web", "type": "pamUser", "title": "web-admin", "login": "admin"}
            ],
            "resources": [
                {
                    "uid_ref": "res.db",
                    "type": "pamDatabase",
                    "title": "mssql-01",
                    "database_type": "mssql",
                    "host": "10.0.0.5",
                    "port": 1433,  # int port vs live str "1433"
                },
                {
                    "uid_ref": "res.rbi",
                    "type": "pamRemoteBrowser",
                    "title": "portal",
                    "url": "https://portal.example",
                    "pam_settings": {
                        "connection": {
                            "protocol": "http",
                            "autofill_credentials_uid_ref": "usr.web",
                            "ignore_server_cert": True,
                        }
                    },
                },
            ],
        }
    )
    changes = compute_diff(manifest, [usr_live, db_live, rbi_live], manifest_name="live-reg")
    assert all(c.kind is ChangeKind.NOOP for c in changes)

    # _field_drift: SecretStr matches plaintext str without false drift, and redacts any mismatch
    from keeper_manifest.providers._commander_cli_helpers import _field_drift

    assert (
        _field_drift(
            {"password": SecretStr("pw123"), "saas_plugins": [], "rotation_scripts": []},
            {"password": "pw123"},  # pragma: allowlist secret
        )
        == {}
    )
    mismatch = _field_drift({"password": SecretStr("new-pw")}, {"password": "old-pw"})
    assert mismatch == {"password": {"expected": "[REDACTED]", "observed": "[REDACTED]"}}

    # _payload_for_extend normalizes mssql -> sql-server for standard pam project extend too
    ext = _payload_for_extend(
        {
            "pam_data": {
                "users": [],
                "resources": [
                    {
                        "type": "pamDatabase",
                        "title": "db1",
                        "pam_settings": {"connection": {"protocol": "mssql", "port": 1433}},
                    }
                ],
            }
        },
        resources_folder_name="Proj - Resources",
        users_folder_name="Proj - Users",
    )
    assert ext["pam_data"]["resources"][0]["pam_settings"]["connection"]["protocol"] == "sql-server"


def test_pam_core_apply_batch_marker_defaults_missing_uid_to_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_handlers import vault as vault_handler_mod

    uid_1 = "PAM_BATCH_NEW_UID_AAA1"
    uid_2 = "PAM_BATCH_NEW_UID_AAA2"
    fake_params = types.SimpleNamespace(
        record_cache={},
        record_owner_cache={
            uid_1: types.SimpleNamespace(owner=True),
            uid_2: types.SimpleNamespace(owner=True),
        },
    )
    live_rows = [
        LiveRecord(
            keeper_uid=uid_1,
            title="box-1",
            resource_type="pamMachine",
            folder_uid="FOLDER_1",
            payload={"title": "box-1", "_vault_owner_verified": True},
            owned=True,
        ),
        LiveRecord(
            keeper_uid=uid_2,
            title="box-2",
            resource_type="pamMachine",
            folder_uid="FOLDER_1",
            payload={"title": "box-2", "_vault_owner_verified": True},
            owned=True,
        ),
    ]
    provider = CommanderCliProvider(
        folder_uid="FOLDER_1",
        manifest_source={
            "schema": "pam-environment.v1",
            "name": "pam-batch-test",
            "resources": [
                {"uid_ref": "res.box1", "type": "pamMachine", "title": "box-1"},
                {"uid_ref": "res.box2", "type": "pamMachine", "title": "box-2"},
            ],
        },
    )
    discover_calls = [0]

    def fake_discover() -> list[LiveRecord]:
        discover_calls[0] += 1
        return [] if discover_calls[0] == 1 else list(live_rows)

    handler = provider._pam_core_handler()
    monkeypatch.setattr(handler, "_get_keeper_params", lambda: fake_params)
    monkeypatch.setattr(handler, "_get_cached_keeper_params", lambda: fake_params)
    monkeypatch.setattr(handler, "_with_keeper_session_refresh", lambda fn: fn())
    monkeypatch.setattr(handler, "_discover", fake_discover)
    monkeypatch.setattr(handler, "_pam_scaffold_folders", lambda *_a, **_kw: {})
    monkeypatch.setattr(handler, "_resolve_project_resources_folder", lambda _name: "FOLDER_1")
    monkeypatch.setattr(handler, "_apply_rotation_settings", lambda *_a, **_kw: [])
    monkeypatch.setattr(handler, "_run_cmd", lambda _argv: "")
    monkeypatch.setattr(
        handler,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )

    class FakeMarkerHandler:
        def write_markers_batch(self, _items: list[tuple[str, dict[str, Any]]]) -> dict[str, bool]:
            # Return uid_1=True, omit uid_2 -> uid_2 marker_written must default to False.
            return {uid_1: True}

    monkeypatch.setattr(
        vault_handler_mod.VaultHandler,
        "for_marker_writes",
        staticmethod(lambda **_kw: FakeMarkerHandler()),
    )

    plan = Plan(
        "pam-batch-test",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="res.box1",
                resource_type="pamMachine",
                title="box-1",
                after={"title": "box-1"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="res.box2",
                resource_type="pamMachine",
                title="box-2",
                after={"title": "box-2"},
            ),
        ],
        ["res.box1", "res.box2"],
    )
    outcomes = handler.apply_plan(plan)
    assert len(outcomes) == 2
    by_ref = {o.uid_ref: o for o in outcomes}
    assert by_ref["res.box1"].details["marker_written"] is True
    assert by_ref["res.box2"].details["marker_written"] is False
