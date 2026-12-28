"""Unit tests for Commander 18.1.10 / 18.1.11 compatibility hardening and capability probes."""

from __future__ import annotations

import argparse
import json
import types
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from keeper_manifest.core.capabilities import KNOWN_SDK_CAPABILITIES
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import commander_cli, commander_version
from keeper_manifest.providers._commander_cli_helpers import (
    _contains_pam_filedata_host_paths,
    _service_mode_command_payload,
)
from keeper_manifest.providers._commander_handlers.keeper_drive import KeeperDriveHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider

# ── KC-1543 (02a02cf): discover_saas_rotation fails closed on JSON error envelopes ──


def test_discover_saas_rotation_fails_closed_on_18_1_11_json_error_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(commander_version, "supports_saas_config_format_json", lambda: True)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = object()
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())

    class FakeSaasErrorStdoutCommand:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            print(json.dumps({"error": "Could not find the gateway configuration for GW-MISS."}))
            return None

    import keepercommander.commands.pam_saas.config as saas_cfg_mod

    monkeypatch.setattr(saas_cfg_mod, "PAMActionSaasConfigCommand", FakeSaasErrorStdoutCommand)

    with pytest.raises(CapabilityError, match="Could not find the gateway configuration"):
        provider.discover_saas_rotation(
            {"rotations": [{"uid_ref": "okta", "gateway_uid": "GW-MISS"}]}
        )


def test_discover_saas_rotation_fails_closed_on_dict_error_envelope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(commander_version, "supports_saas_config_format_json", lambda: True)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = object()
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())

    class FakeSaasErrorDictCommand:
        def execute(self, _params: object, **_kwargs: Any) -> dict[str, Any]:
            return {"error": {"detail": "Multiple configurations found for gateway GW-DUP."}}

    import keepercommander.commands.pam_saas.config as saas_cfg_mod

    monkeypatch.setattr(saas_cfg_mod, "PAMActionSaasConfigCommand", FakeSaasErrorDictCommand)

    with pytest.raises(CapabilityError, match="Multiple configurations found"):
        provider.discover_saas_rotation(
            {"rotations": [{"uid_ref": "okta", "gateway_uid": "GW-DUP"}]}
        )


# ── KC-1532 (02a02cf) & KC-1530 (995e245): Service Mode pre-flight blocks ──


@pytest.mark.parametrize(
    "payload",
    [
        {"pam_data": {"resources": [{"title": "m1", "attachments": ["/etc/passwd"]}]}},
        {"pam_data": {"resources": [{"title": "m1", "scripts": [{"file": "./rotate.sh"}]}]}},
        {"pam_data": {"users": [{"title": "u1", "attachments": [{"file": "id_rsa"}]}]}},
        {"scripts": "inline-path.py"},
    ],
)
def test_service_mode_payload_rejects_pam_filedata_host_paths(
    tmp_path: Path,
    payload: dict[str, Any],
) -> None:
    assert _contains_pam_filedata_host_paths(payload) is True
    bundle = tmp_path / "pam_import.json"
    bundle.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(CapabilityError, match="Local attachment and script paths"):
        _service_mode_command_payload(["pam", "project", "import", "--file", str(bundle)])

    with pytest.raises(CapabilityError, match="Local attachment and script paths"):
        _service_mode_command_payload(["pam", "project", "extend", "--filename", str(bundle)])


def test_service_mode_payload_allows_clean_pam_filedata(tmp_path: Path) -> None:
    payload = {
        "pam_data": {
            "resources": [
                {
                    "title": "m1",
                    "attachments": [],
                    "scripts": [{"name": "noop", "command": "echo ok"}],
                }
            ]
        }
    }
    assert _contains_pam_filedata_host_paths(payload) is False
    bundle = tmp_path / "pam_clean.json"
    bundle.write_text(json.dumps(payload), encoding="utf-8")

    cmd, filedata = _service_mode_command_payload(
        ["pam", "project", "import", "--file", str(bundle)]
    )
    assert cmd == "pam project import --filename=FILEDATA"
    assert filedata == payload


@pytest.mark.parametrize("verb", ["nsf-convert", "nsf-convert-record", "nsf-convert-folder"])
def test_service_mode_payload_blocks_permanent_nsf_conversions(verb: str) -> None:
    with pytest.raises(CapabilityError, match="does not permit permanent NSF conversion"):
        _service_mode_command_payload([verb, "--force", "UID_1"])


# ── Runtime probes for Commander 18.1.10 & 18.1.11 ──


def test_18_1_10_and_18_1_11_probes_against_pinned_commander() -> None:
    commander_version.get_commander_version.cache_clear()
    profile = commander_version.build_commander_capability_profile(provider="commander")

    new_caps = (
        "nsf_convert_folder",
        "apply_membership_pam_project",
        "export_include_empty_folders",
        "ksm_federated_clients",
        "service_mode_federated_login",
        "login_skip_scan",
    )
    for cap in new_caps:
        assert cap in KNOWN_SDK_CAPABILITIES
        assert profile.supports_capability(cap) is True, f"Pinned 18.1.11 must satisfy {cap}"

    assert commander_version.supports_nsf_convert_folder() is True
    assert commander_version.supports_apply_membership_pam_project() is True
    assert commander_version.supports_export_include_empty_folders() is True
    assert commander_version.supports_ksm_federated_clients() is True
    assert commander_version.supports_service_mode_federated_login() is True
    assert commander_version.supports_login_skip_scan() is True


def test_18_1_10_and_18_1_11_probes_respect_version_gates() -> None:
    try:
        with patch("importlib.metadata.version", return_value="18.1.9"):
            commander_version.get_commander_version.cache_clear()
            assert commander_version.supports_apply_membership_pam_project() is False
            assert commander_version.supports_export_include_empty_folders() is False
            assert commander_version.supports_nsf_convert_folder() is False
            assert commander_version.supports_ksm_federated_clients() is False
            assert commander_version.supports_service_mode_federated_login() is False
            assert commander_version.supports_login_skip_scan() is False

        with patch("importlib.metadata.version", return_value="18.1.10"):
            commander_version.get_commander_version.cache_clear()
            assert commander_version.supports_apply_membership_pam_project() is True
            assert commander_version.supports_export_include_empty_folders() is True
            assert commander_version.supports_nsf_convert_folder() is False
            assert commander_version.supports_ksm_federated_clients() is False
            assert commander_version.supports_service_mode_federated_login() is False
            assert commander_version.supports_login_skip_scan() is False
    finally:
        commander_version.get_commander_version.cache_clear()


def test_ksm_federated_probe_requires_method_and_parser_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeKSMMissingMethod:
        def get_parser(self) -> argparse.ArgumentParser:
            p = argparse.ArgumentParser()
            p.add_argument("--federated", action="store_true")
            p.add_argument("--oidc-issuer")
            p.add_argument("--oidc-subject")
            p.add_argument("--access-type")
            return p

    monkeypatch.setattr(commander_version, "get_commander_version", lambda: (18, 1, 11))
    monkeypatch.setattr(
        commander_version,
        "import_commander_module",
        lambda _name: types.SimpleNamespace(KSMCommand=FakeKSMMissingMethod),
    )
    assert commander_version.supports_ksm_federated_clients() is False


# ── KC-1530 (995e245): nsf-convert-folder helpers on VaultHandler & KeeperDriveHandler ──


def test_vault_and_keeper_drive_nsf_convert_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    recorded_cmds: list[list[str]] = []

    def fake_run_cmd(args: list[str]) -> str:
        recorded_cmds.append(list(args))
        return "folder-converted"

    classic_uid_1 = "ClassicFolderUid000001"
    classic_uid_2 = "ClassicFolderUid000002"
    classic_uid_3 = "ClassicFolderUid000003"
    nsf_dest_1 = "NsfDestFolderUid000001"
    classic_uid_kd = "ClassicFolderUidKd0001"
    nsf_dest_kd = "NsfDestFolderUidKd0001"

    owned_params = types.SimpleNamespace(
        root_folder=types.SimpleNamespace(type="/", uid="", subfolders=[classic_uid_1]),
        folder_cache={
            classic_uid_1: types.SimpleNamespace(
                uid=classic_uid_1,
                type="user_folder",
                parent_uid="",
                subfolders=[],
            )
        },
        shared_folder_cache={},
    )
    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: owned_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    monkeypatch.setattr(commander_version, "supports_nsf_convert_folder", lambda: True)

    assert (
        provider._convert_folder_to_nsf(classic_uid_1, folder_uid=nsf_dest_1) == "folder-converted"
    )
    assert recorded_cmds[-1] == [
        "nsf-convert-folder",
        "--force",
        f"--folder={nsf_dest_1}",
        classic_uid_1,
    ]

    assert provider._nsf_convert_folder(classic_uid_2, dry_run=True) == "folder-converted"
    assert recorded_cmds[-1] == ["nsf-convert-folder", "--dry-run", classic_uid_2]

    assert provider._nsf_convert_folder(classic_uid_3, retry=True) == "folder-converted"
    assert recorded_cmds[-1] == ["nsf-convert-folder", "--retry", classic_uid_3]

    # Reject --retry + --force combination
    with pytest.raises(CapabilityError, match="--retry cannot be combined with --force"):
        provider._convert_folder_to_nsf(classic_uid_1, force=True, retry=True)

    # Reject empty source
    with pytest.raises(CapabilityError, match="Classic folder UID"):
        provider._convert_folder_to_nsf("   ")

    # KeeperDriveHandler in-process dispatch
    in_proc_calls: list[dict[str, Any]] = []

    class FakeFolderConvertCommand:
        def execute(self, params_arg: Any, **kwargs: Any) -> dict[str, Any]:
            in_proc_calls.append({"params": params_arg, **kwargs})
            return {"converted_source": kwargs.get("source")}

    import keepercommander.commands.nested_share_folder as nsf_mod

    monkeypatch.setattr(nsf_mod, "NestedShareFolderConvertCommand", FakeFolderConvertCommand)
    kd_handler = KeeperDriveHandler(get_keeper_params=lambda: "PARAMS_OBJ")
    res = kd_handler.nsf_convert_folder(classic_uid_kd, folder_uid=nsf_dest_kd, dry_run=True)
    assert res == {"converted_source": classic_uid_kd}
    assert in_proc_calls == [
        {
            "params": "PARAMS_OBJ",
            "source": classic_uid_kd,
            "force": False,
            "dry_run": True,
            "retry": False,
            "folder_uid": nsf_dest_kd,
        }
    ]

    with pytest.raises(CapabilityError, match="--retry cannot be combined with --force"):
        kd_handler.convert_folder_to_nsf(classic_uid_kd, force=True, retry=True)

    # Unsupported Commander raises CapabilityError
    monkeypatch.setattr(commander_version, "supports_nsf_convert_folder", lambda: False)
    with pytest.raises(CapabilityError, match="requires keepercommander 18.1.11"):
        provider._convert_folder_to_nsf(classic_uid_1)
    with pytest.raises(CapabilityError, match="requires keepercommander 18.1.11"):
        kd_handler.convert_folder_to_nsf(classic_uid_kd)
