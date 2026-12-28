"""Tests for Commander capability probes.

Capability probes replace coarse version checks for individual commands.
"""

from __future__ import annotations

import argparse
import types
from unittest import mock

import pytest

from keeper_manifest.providers import commander_version
from keeper_manifest.providers.commander_version import (
    supports_pam_cnapp_commands,
    supports_pam_project_cyberark_import,
    supports_pam_project_export,
    supports_rotation_info_json,
    supports_secrets_manager_token_add,
    supports_secrets_manager_usage_report,
)


def test_supports_pam_project_export_returns_bool() -> None:
    """Probe must return a bool, not raise."""
    result = supports_pam_project_export()
    assert isinstance(result, bool)


def test_supports_rotation_info_json_returns_bool() -> None:
    result = supports_rotation_info_json()
    assert isinstance(result, bool)


def test_supports_secrets_manager_token_add_returns_bool() -> None:
    result = supports_secrets_manager_token_add()
    assert isinstance(result, bool)


def test_supports_secrets_manager_usage_report_returns_bool() -> None:
    result = supports_secrets_manager_usage_report()
    assert isinstance(result, bool)


def test_supports_pam_project_cyberark_import_returns_bool() -> None:
    result = supports_pam_project_cyberark_import()
    assert isinstance(result, bool)


def test_supports_pam_cnapp_commands_returns_bool() -> None:
    result = supports_pam_cnapp_commands()
    assert isinstance(result, bool)


def test_pam_project_export_probe_handles_import_error() -> None:
    """If the import path doesn't exist, probe returns False, doesn't raise."""
    with mock.patch.object(commander_version, "import_commander_module", side_effect=ImportError):
        assert supports_pam_project_export() is False


def test_pam_project_export_probe_detects_command_class(
    monkeypatch,
) -> None:
    class PAMProjectExportCommand:
        pass

    fake_module = types.SimpleNamespace(PAMProjectExportCommand=PAMProjectExportCommand)

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.pam_import.export":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_pam_project_export() is True


def test_rotation_info_json_probe_inspects_parser(
    monkeypatch,
) -> None:
    class PAMRouterGetRotationInfo:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("--record-uid", dest="record_uid")
            parser.add_argument("--format", dest="format", choices=["table", "json"])
            return parser

    fake_module = types.SimpleNamespace(PAMRouterGetRotationInfo=PAMRouterGetRotationInfo)

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.discoveryrotation":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_rotation_info_json() is True


def test_rotation_info_json_probe_rejects_parser_without_json(
    monkeypatch,
) -> None:
    class PAMRouterGetRotationInfo:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("--record-uid", dest="record_uid")
            parser.add_argument("--format", dest="format", choices=["table"])
            return parser

    fake_module = types.SimpleNamespace(PAMRouterGetRotationInfo=PAMRouterGetRotationInfo)

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.discoveryrotation":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_rotation_info_json() is False


def test_secrets_manager_token_add_probe_detects_positional_command(
    monkeypatch,
) -> None:
    class KSMCommand:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("command", nargs="*", help='"app list" or "token add"')
            return parser

        def execute(self, params, **kwargs):
            ksm_obj = "token"
            ksm_action = "add"
            if ksm_obj == "token" and ksm_action == "add":
                return self.add_client(params, **kwargs)
            return None

        def add_client(self, params, **kwargs):
            return None

    fake_module = types.SimpleNamespace(KSMCommand=KSMCommand, available_ksm_commands="")

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.ksm":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_secrets_manager_token_add() is True


def test_secrets_manager_token_add_probe_rejects_missing_token_help(
    monkeypatch,
) -> None:
    class KSMCommand:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("command", nargs="*", help='"app list" or "client add"')
            return parser

    fake_module = types.SimpleNamespace(KSMCommand=KSMCommand, available_ksm_commands="")

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.ksm":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_secrets_manager_token_add() is False


def test_secrets_manager_usage_probe_detects_parser_and_handler(
    monkeypatch,
) -> None:
    class KSMCommand:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("command", nargs="*", help='"usage" or "app list"')
            return parser

        @staticmethod
        def execute_usage(params, **kwargs):
            return None

    usage_parser = argparse.ArgumentParser()
    usage_parser.add_argument("--format", choices=["table", "json"])
    fake_module = types.SimpleNamespace(
        KSMCommand=KSMCommand,
        available_ksm_commands="secrets-manager usage",
        ksm_usage_parser=usage_parser,
    )

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.ksm":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_secrets_manager_usage_report() is True


def test_pam_project_cyberark_import_probe_inspects_required_flags(
    monkeypatch,
) -> None:
    class CyberArkPAMImportCommand:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("server")
            parser.add_argument("--config", dest="config")
            parser.add_argument("--gateway", dest="gateway")
            parser.add_argument("--folder-mode", dest="folder_mode")
            parser.add_argument("--dry-run", dest="dry_run", action="store_true")
            return parser

    fake_module = types.SimpleNamespace(CyberArkPAMImportCommand=CyberArkPAMImportCommand)

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.pam_import.cyberark_import":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_pam_project_cyberark_import() is True


def test_pam_cnapp_probe_detects_config_and_queue_groups(
    monkeypatch,
) -> None:
    class PAMCnappCommand:
        def __init__(self):
            self._commands = {"config": object(), "queue": object()}

    class PAMCnappConfigCommand:
        def __init__(self):
            self._commands = {"set": object(), "read": object(), "delete": object()}

    class PAMCnappQueueCommand:
        def __init__(self):
            self._commands = {"list": object(), "remediate": object(), "set-status": object()}

    fake_module = types.SimpleNamespace(
        PAMCnappCommand=PAMCnappCommand,
        PAMCnappConfigCommand=PAMCnappConfigCommand,
        PAMCnappQueueCommand=PAMCnappQueueCommand,
    )

    def fake_import_commander_module(name: str):
        if name == "keepercommander.commands.pam.cnapp_commands":
            return fake_module
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)

    assert supports_pam_cnapp_commands() is True


def test_km14_capability_profile_and_family_descriptor_schema_and_fail_closed() -> None:
    """KM-14: CapabilityProfile and FamilyDescriptor expose schema_version=1 and fail closed."""
    from keeper_manifest.core.capabilities import (
        CAPABILITY_SCHEMA_VERSION,
        FAMILY_DESCRIPTORS,
        CapabilityProfile,
        FamilyDescriptor,
        get_family_descriptor,
        parse_semver_tuple,
    )

    assert CAPABILITY_SCHEMA_VERSION == 1
    assert len(FAMILY_DESCRIPTORS) == 58

    vault_desc = get_family_descriptor("keeper-vault.v1")
    assert isinstance(vault_desc, FamilyDescriptor)
    assert vault_desc.schema_version == 1
    desc_dict = vault_desc.to_dict()
    assert desc_dict["schema_version"] == 1
    assert desc_dict["family_id"] == "keeper-vault.v1"
    assert desc_dict["lane"] == "commander"
    assert get_family_descriptor("nonexistent-family.v99") is None

    # Unparseable or out-of-range version strings fail closed.
    assert parse_semver_tuple(None) is None
    assert parse_semver_tuple("") is None
    assert parse_semver_tuple("unknown-dev") is None
    assert parse_semver_tuple("18.1.9") == (18, 1, 9)
    assert parse_semver_tuple("18.1.9rc2") == (18, 1, 9)

    # Version string alone or standalone binary_version NEVER grants positive SDK capability.
    version_only_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset(),
        binary_version="18.1.9",
    )
    assert version_only_profile.schema_version == 1
    assert version_only_profile.to_dict()["schema_version"] == 1
    assert version_only_profile.supports_capability("pam_cnapp") is False
    assert version_only_profile.supports_capability("rotation_info_json") is False
    assert version_only_profile.supports_capability("unknown_capability_xyz") is False
    assert version_only_profile.supports_family("keeper-vault.v1", "apply") is False

    # Major ceiling (>=19) or below-floor (0.0.0) fails closed even if capability token were injected.
    ceiling_profile = CapabilityProfile(
        provider="commander",
        package_version="19.0.0",
        version_tuple=(19, 0, 0),
        sdk_capabilities=frozenset({"sdk_installed", "pam_cnapp"}),
    )
    assert ceiling_profile.supports_capability("pam_cnapp") is False
    assert ceiling_profile.supports_family("keeper-vault.v1", "plan") is False

    # Unknown provider / family / operation fail closed.
    good_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed", "pam_cnapp", "rotation_info_json"}),
    )
    assert good_profile.supports_capability("pam_cnapp") is True
    assert good_profile.supports_capability("unknown_capability") is False
    assert good_profile.supports_family("unknown-family.v1", "plan") is False
    assert good_profile.supports_family("keeper-vault.v1", "unknown_op") is False

    bad_provider_profile = CapabilityProfile(
        provider="imaginary-provider",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed"}),
    )
    assert bad_provider_profile.supports_family("keeper-vault.v1", "validate") is False
    assert bad_provider_profile.supports_family("keeper-vault.v1", "plan") is False


def test_km14_build_commander_capability_profile_separates_binary_and_respects_monkeypatches(
    monkeypatch,
) -> None:
    """KM-14: Runtime profile derives positive support from imported SDK probes, never binary version."""
    from keeper_manifest.core.capabilities import CapabilityProfile

    commander_version.get_commander_version.cache_clear()
    commander_version.supports_pam_connection_ai.cache_clear()
    commander_version.supports_pam_project_kcm_commands.cache_clear()

    # Simulate missing keepercommander package (0.0.0) while standalone binary claims 18.1.9.
    monkeypatch.setattr(commander_version, "commander_version", lambda: "0.0.0")
    monkeypatch.setattr(commander_version, "keeper_binary_version", lambda: "18.1.9")
    commander_version.get_commander_version.cache_clear()

    degraded = commander_version.build_commander_capability_profile(provider="commander")
    assert isinstance(degraded, CapabilityProfile)
    assert degraded.binary_version == "18.1.9"
    assert degraded.version_tuple == (0, 0, 0)
    assert degraded.supports_capability("pam_cnapp") is False
    assert degraded.supports_family("keeper-vault.v1", "plan") is False

    # Restore real pinned SDK and verify positive probed profile + legacy alias parity.
    monkeypatch.undo()
    commander_version.get_commander_version.cache_clear()
    commander_version.supports_pam_connection_ai.cache_clear()
    commander_version.supports_pam_project_kcm_commands.cache_clear()

    live_profile = commander_version.build_commander_capability_profile(provider="commander")
    assert live_profile.version_tuple == (18, 2, 1)
    assert live_profile.supports_capability("sdk_installed") is True
    assert live_profile.supports_capability("pam_cnapp") is commander_version.supports_pam_cnapp()
    assert (
        live_profile.supports_capability("rotation_info_json")
        == commander_version.v18_rotation_info_json()
    )
    assert (
        live_profile.supports_capability("secrets_manager_token_add")
        == commander_version.v18_sm_token_add()
    )
    assert (
        live_profile.supports_capability("pam_project_cyberark_import")
        == commander_version.v18_project_cyberark_import()
    )
    assert live_profile.supports_family("keeper-vault.v1", "plan") is True
    assert live_profile.supports_family("ai-agent.v1", "plan") is False


def test_km14_schema_version_mismatch_fails_closed(monkeypatch) -> None:
    """KM-14: Unsupported schema_version on CapabilityProfile or FamilyDescriptor fails closed."""
    import dataclasses

    from keeper_manifest.core import capabilities as cap_mod
    from keeper_manifest.core.capabilities import (
        CapabilityProfile,
        evaluate_static_family_support,
        get_family_descriptor,
    )

    bad_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed", "pam_cnapp"}),
        schema_version=99,
    )
    assert bad_profile.supports_capability("sdk_installed") is False
    bad_prof_dec = bad_profile.evaluate_family("keeper-vault.v1", "plan")
    assert bad_prof_dec.supported is False
    assert bad_prof_dec.reason is not None and "schema_version" in bad_prof_dec.reason

    vault_desc = get_family_descriptor("keeper-vault.v1")
    assert vault_desc is not None
    bad_desc = dataclasses.replace(vault_desc, schema_version=99)
    assert bad_desc.supports_operation("mock", "validate") is False
    assert bad_desc.supports_operation("commander", "plan") is False

    monkeypatch.setattr(
        cap_mod,
        "get_family_descriptor",
        lambda fid: bad_desc if fid == "keeper-vault.v1" else get_family_descriptor(fid),
    )
    static_dec = evaluate_static_family_support("mock", "keeper-vault.v1", "validate")
    assert static_dec.supported is False
    assert static_dec.reason is not None and "schema_version" in static_dec.reason

    good_profile = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed"}),
    )
    eval_dec = good_profile.evaluate_family("keeper-vault.v1", "plan")
    assert eval_dec.supported is False
    assert eval_dec.reason is not None and "schema_version" in eval_dec.reason


def test_c2b_cap01_pam_field_dependent_runtime_capabilities_and_advisories() -> None:
    """C2B-CAP-01 / ADV-01 / ADV-02 / CAP-03: Field-sensitive SDK capabilities & helper contracts."""
    import types

    from keeper_manifest.core.capabilities import (
        CapabilityProfile,
        get_family_descriptor,
    )
    from keeper_manifest.core.domains.pam.models_connection_profile import (
        PamConnectionProfileManifestV1,
    )
    from keeper_manifest.core.domains.pam.models_secrets_sync import SecretsSyncManifestV1
    from keeper_manifest.core.models import Manifest

    sdk_only = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed"}),
    )
    with_ai = CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed", "pam_connection_ai"}),
    )
    mock_profile = CapabilityProfile(provider="mock")

    base_pam_doc = {
        "version": "1",
        "name": "pam-ai-rbi",
        "gateways": [
            {
                "uid_ref": "gw.main",
                "name": "main-gw",
                "mode": "reference_existing",
                "keeper_uid": "GwUid1234567890abcdefg",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.local",
                "environment": "local",
                "title": "LocalCfg",
                "gateway_uid_ref": "gw.main",
            }
        ],
    }

    rbi_ai_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "resources": [
                {
                    "uid_ref": "res.rbi",
                    "type": "pamRemoteBrowser",
                    "title": "AdminPortal",
                    "url": "https://portal.internal",
                    "pam_configuration_uid_ref": "cfg.local",
                    "pam_settings": {"connection": {"ai": {"enabled": True}}},
                }
            ],
        }
    )
    machine_ai_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "resources": [
                {
                    "uid_ref": "res.ssh",
                    "type": "pamMachine",
                    "title": "Bastion",
                    "host": "10.0.0.5",
                    "pam_configuration_uid_ref": "cfg.local",
                    "pam_settings": {"connection": {"ai": {"session_terminate": "on"}}},
                }
            ],
        }
    )
    no_ai_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "resources": [
                {
                    "uid_ref": "res.rbi",
                    "type": "pamRemoteBrowser",
                    "title": "AdminPortal",
                    "url": "https://portal.internal",
                    "pam_configuration_uid_ref": "cfg.local",
                }
            ],
        }
    )

    rbi_dec = sdk_only.evaluate_family("pam-environment.v1", "plan", manifest=rbi_ai_manifest)
    assert rbi_dec.supported is False
    assert rbi_dec.reason is not None and "pam_connection_ai" in rbi_dec.reason

    mach_dec = sdk_only.evaluate_family("pam-environment.v1", "apply", manifest=machine_ai_manifest)
    assert mach_dec.supported is False
    assert mach_dec.reason is not None and "pam_connection_ai" in mach_dec.reason

    # Positive controls for PAM AI vs non-AI vs mock
    assert (
        sdk_only.evaluate_family("pam-environment.v1", "plan", manifest=no_ai_manifest).supported
        is True
    )
    assert (
        with_ai.evaluate_family("pam-environment.v1", "plan", manifest=rbi_ai_manifest).supported
        is True
    )
    assert (
        mock_profile.evaluate_family(
            "pam-environment.v1", "plan", manifest=rbi_ai_manifest
        ).supported
        is True
    )

    # Additional field-bound PAM / connection-profile / secrets-sync capabilities
    gh_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "pam_configurations": [
                {
                    "uid_ref": "cfg.gh",
                    "environment": "github",
                    "title": "GitHubCfg",
                    "gateway_uid_ref": "gw.main",
                }
            ],
        }
    )
    gh_dec = sdk_only.evaluate_family("pam-environment.v1", "plan", manifest=gh_manifest)
    assert gh_dec.supported is False and "pam_config_github" in (gh_dec.reason or "")

    hc_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "pam_configurations": [
                {
                    "uid_ref": "cfg.hc",
                    "environment": "hashicorp",
                    "title": "VaultCfg",
                    "gateway_uid_ref": "gw.main",
                }
            ],
        }
    )
    hc_dec = sdk_only.evaluate_family("pam-environment.v1", "plan", manifest=hc_manifest)
    assert hc_dec.supported is False and "pam_config_hashicorp" in (hc_dec.reason or "")

    rbi_flags_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "resources": [
                {
                    "uid_ref": "res.rbi2",
                    "type": "pamRemoteBrowser",
                    "title": "ClipboardPortal",
                    "url": "https://clip.internal",
                    "pam_configuration_uid_ref": "cfg.local",
                    "pam_settings": {
                        "connection": {
                            "allow_supply_user": True,
                            "clipboard_buffer_size": "1mb",
                        }
                    },
                }
            ],
        }
    )
    rbi_flags_dec = sdk_only.evaluate_family(
        "pam-environment.v1", "plan", manifest=rbi_flags_manifest
    )
    assert rbi_flags_dec.supported is False
    assert "rbi_allow_supply_user" in (rbi_flags_dec.reason or "")
    assert "rbi_clipboard_buffer_size" in (rbi_flags_dec.reason or "")

    rdp_pam_manifest = Manifest.model_validate(
        {
            **base_pam_doc,
            "resources": [
                {
                    "uid_ref": "res.win",
                    "type": "pamMachine",
                    "title": "WinHost",
                    "host": "10.0.0.9",
                    "pam_configuration_uid_ref": "cfg.local",
                    "pam_settings": {"connection": {"drive_redirection_path": "user"}},
                }
            ],
        }
    )
    rdp_pam_dec = sdk_only.evaluate_family("pam-environment.v1", "plan", manifest=rdp_pam_manifest)
    assert rdp_pam_dec.supported is False and "rdp_drive_redirection_path" in (
        rdp_pam_dec.reason or ""
    )

    rdp_prof_manifest = PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "rdp-prof",
            "profiles": [
                {
                    "uid_ref": "prof.rdp",
                    "name": "win-rdp",
                    "protocol": "rdp",
                    "rdp": {"drive_redirection_path": "user"},
                }
            ],
        }
    )
    rdp_prof_dec = sdk_only.evaluate_family(
        "pam-connection-profile.v1", "plan", manifest=rdp_prof_manifest
    )
    assert rdp_prof_dec.supported is False and "rdp_drive_redirection_path" in (
        rdp_prof_dec.reason or ""
    )

    uss_manifest = SecretsSyncManifestV1.model_validate(
        {
            "schema": "keeper-secrets-sync.v1",
            "name": "uss-bucket",
            "sync_configs": [
                {
                    "uid_ref": "uss.aws",
                    "network_uid": "NetUid1234567890abcdef",
                    "object_storage_bucket": "my-bucket",
                }
            ],
        }
    )
    uss_dec = sdk_only.evaluate_family("keeper-secrets-sync.v1", "plan", manifest=uss_manifest)
    assert uss_dec.supported is False and "uss_object_storage_bucket" in (uss_dec.reason or "")

    # C2B-CAP-ADV-01: Mapping and typed object parity + primitive manifest fail-closed
    dict_cnapp = sdk_only.evaluate_family(
        "cspm-remediation.v1", "plan", manifest={"cnapp": {"provider": "wiz"}}
    )
    ns_cnapp = sdk_only.evaluate_family(
        "cspm-remediation.v1",
        "plan",
        manifest=types.SimpleNamespace(cnapp={"provider": "wiz"}),
    )
    assert dict_cnapp.supported is False and ns_cnapp.supported is False
    assert (
        sdk_only.evaluate_family("cspm-remediation.v1", "plan", manifest={"cnapp": None}).supported
        is True
    )
    assert (
        sdk_only.evaluate_family("cspm-remediation.v1", "plan", manifest="bad").supported is False
    )

    # C2B-CAP-ADV-02: Non-commander profiles never grant Commander SDK capabilities
    imag_prof = CapabilityProfile(
        provider="imaginary",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed", "pam_cnapp"}),
    )
    assert imag_prof.supports_capability("pam_cnapp") is False
    mock_with_caps = CapabilityProfile(
        provider="mock",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed", "pam_cnapp"}),
    )
    assert mock_with_caps.supports_capability("pam_cnapp") is False

    # C2B-CAP-03: gateway-ha.v1 descriptor discover_mode + truthful support_notes
    gw_desc = get_family_descriptor("gateway-ha.v1")
    assert gw_desc is not None
    assert gw_desc.discover_mode == "partial"
    assert gw_desc.support_notes is not None
    assert "max_instances" in gw_desc.support_notes
    assert "discover_gateway_ha" in gw_desc.support_notes
    assert "intentionally blocked" not in gw_desc.support_notes.lower()
    assert "discover fails closed" not in gw_desc.support_notes.lower()


@pytest.mark.parametrize(
    "resource_type", ["pamMachine", "pamDatabase", "pamDirectory", "pamRemoteBrowser"]
)
@pytest.mark.parametrize("ai", [{"enabled": False}, {"session_terminate": "off"}])
def test_pam_ai_typed_and_mapping_field_controls(resource_type: str, ai: dict) -> None:
    from keeper_manifest.core.capabilities import CapabilityProfile
    from keeper_manifest.core.models import Manifest

    doc = {
        "version": "1",
        "name": "ai-field-controls",
        "resources": [
            {
                "uid_ref": "res.test",
                "type": resource_type,
                "title": "Test resource",
                **(
                    {"url": "https://example.test"}
                    if resource_type == "pamRemoteBrowser"
                    else {"host": "host.test"}
                ),
                **({"database_type": "mysql"} if resource_type == "pamDatabase" else {}),
                **(
                    {"directory_type": "active_directory"}
                    if resource_type == "pamDirectory"
                    else {}
                ),
                "pam_settings": {"connection": {"ai": ai}},
            }
        ],
    }
    typed = Manifest.model_validate(doc)
    if resource_type == "pamRemoteBrowser":
        assert typed.resources[0].pam_settings.connection.__pydantic_extra__["ai"] == ai
    for manifest in (doc, typed):
        for operation in ("plan", "diff", "apply"):
            for caps in ({"sdk_installed"}, {"sdk_installed", "pam_connection_ai"}):
                profile = CapabilityProfile(
                    provider="commander",
                    package_version="18.1.9",
                    version_tuple=(18, 1, 9),
                    sdk_capabilities=frozenset(caps),
                )
                decision = profile.evaluate_family(
                    "pam-environment.v1", operation, manifest=manifest
                )
                assert decision.supported is ("pam_connection_ai" in caps)
                if not decision.supported:
                    assert "pam_connection_ai" in (decision.reason or "")


def test_cnapp_optional_block_preserves_other_descriptor_requirements(monkeypatch) -> None:
    from dataclasses import replace

    from keeper_manifest.core import capabilities

    descriptor = capabilities.get_family_descriptor("cspm-remediation.v1")
    strict = replace(
        descriptor, required_sdk_capabilities=frozenset({"sdk_installed", "pam_cnapp", "proto_pam"})
    )
    monkeypatch.setattr(capabilities, "get_family_descriptor", lambda family: strict)
    profile = capabilities.CapabilityProfile(
        provider="commander",
        package_version="18.1.9",
        version_tuple=(18, 1, 9),
        sdk_capabilities=frozenset({"sdk_installed"}),
    )
    decision = profile.evaluate_family("cspm-remediation.v1", "plan", manifest={"cnapp": None})
    assert decision.supported is False
    assert "proto_pam" in (decision.reason or "")


@pytest.mark.parametrize(
    "module_name",
    [
        "keepercommander.commands.nested_share_folder",
        "keepercommander.commands.nested_share_folder.conversion.conversion_commands",
        "keepercommander.commands.nested_share_folder.conversion_commands",
        None,
    ],
)
def test_nsf_convert_probe_supports_commander_module_layouts(monkeypatch, module_name) -> None:
    """The public export and both historical module layouts remain supported."""

    class NestedShareConvertCommand:
        def get_parser(self):
            parser = argparse.ArgumentParser()
            parser.add_argument("--folder")
            parser.add_argument("--force", action="store_true")
            return parser

    def fake_import_commander_module(name):
        if module_name is not None and name == module_name:
            return types.SimpleNamespace(NestedShareConvertCommand=NestedShareConvertCommand)
        raise ImportError(name)

    monkeypatch.setattr(commander_version, "get_commander_version", lambda: (18, 1, 11))
    monkeypatch.setattr(commander_version, "import_commander_module", fake_import_commander_module)
    assert commander_version.supports_nsf_convert() is (module_name is not None)


def test_commander_18_2_0_new_runtime_probes() -> None:
    """All 5 Commander 18.2.0 probes return True against the pinned 18.2.0 SDK."""
    assert commander_version.supports_rbi_url_flag() is True
    assert commander_version.supports_connection_extended_flags() is True
    assert commander_version.supports_ksm_client_lock() is True
    assert commander_version.supports_ksm_app_user_team() is True
    assert commander_version.supports_ai_agent_enforcements() is True


def test_commander_18_2_0_probes_false_below_18_2_0(monkeypatch) -> None:
    monkeypatch.setattr(commander_version, "get_commander_version", lambda: (18, 1, 12))
    assert commander_version.supports_rbi_url_flag() is False
    assert commander_version.supports_connection_extended_flags() is False
    assert commander_version.supports_ksm_client_lock() is False
    assert commander_version.supports_ksm_app_user_team() is False
    assert commander_version.supports_ai_agent_enforcements() is False
