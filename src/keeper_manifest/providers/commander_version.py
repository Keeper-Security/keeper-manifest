"""Runtime Commander version detection and capability probes."""

from __future__ import annotations

import importlib.metadata as _meta
import inspect
import os
import re
import shutil
import subprocess
import sys
from functools import lru_cache
from importlib import import_module
from typing import Any, cast

from keeper_manifest.core.capabilities import CapabilityProfile, parse_semver_tuple
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd


def commander_version() -> str:
    """Return installed keepercommander version string, or ``0.0.0`` on error."""
    try:
        return _meta.version("keepercommander")
    except Exception:  # noqa: BLE001 - intentional broad catch: optional package metadata fallback
        return "0.0.0"


def keeper_binary_version() -> str | None:
    """Return the version string of the ``keeper`` binary on PATH, or ``None``.

    This helper is diagnostic only. The capability probes below inspect the
    imported ``keepercommander`` Python package and do not execute the
    standalone ``keeper`` binary. Use this helper when an operator may have a
    different binary installed than the package imported by keeper-manifest.
    """
    binary = shutil.which("keeper")
    if not binary:
        return None
    binary = os.path.abspath(binary)
    try:
        with private_child_cwd() as cwd:
            result = subprocess.run(
                [binary, "--version"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
                cwd=cwd,
                env=child_env_for_private_cwd(),
            )
    except (OSError, subprocess.SubprocessError):
        return None

    out = (result.stdout or result.stderr or "").strip()
    for token in out.replace(",", " ").split():
        if token.replace(".", "").isdigit():
            return token
    return out[:50] if out else None


def _version_major(version: str) -> str | None:
    match = re.match(r"\s*(\d+)", version)
    return match.group(1) if match else None


def has_version_mismatch() -> tuple[str, str] | None:
    """Return ``(binary_version, package_version)`` when major versions differ.

    ``None`` means no mismatch was detected, the binary was not found, or one of
    the version strings did not expose a parseable major version.
    """
    pkg_ver = commander_version()
    bin_ver = keeper_binary_version()
    if bin_ver is None:
        return None

    pkg_major = _version_major(pkg_ver)
    bin_major = _version_major(bin_ver)
    if pkg_major is None or bin_major is None:
        return None
    if pkg_major != bin_major:
        return (bin_ver, pkg_ver)
    return None


@lru_cache(maxsize=1)
def get_commander_version() -> tuple[int, int, int]:
    """Return (major, minor, patch) of installed keepercommander, or (0, 0, 0) on error.

    Pre-release suffixes (``rc1``, ``dev0``, ``a1``, ``b2``) are stripped from each
    segment before parsing so ``18.0.0rc1`` correctly gates as v18, not v0.
    """
    import re as _re

    try:
        ver = commander_version()
        parts = ver.split(".")
        nums = []
        for p in parts[:3]:
            m = _re.match(r"(\d+)", p)
            nums.append(int(m.group(1)) if m else 0)
        while len(nums) < 3:
            nums.append(0)
        return (nums[0], nums[1], nums[2])
    except Exception:  # noqa: BLE001 - intentional broad catch: defensive version parse fallback
        return (0, 0, 0)


def v18_or_later() -> bool:
    """True when Commander >=18.0.0 OR env override KEEPER_MANIFEST_COMMANDER_V18=1."""
    if os.environ.get("KEEPER_MANIFEST_COMMANDER_V18") == "1":
        return True
    major, _, _ = get_commander_version()
    return major >= 18


def _command_class(module_name: str, class_name: str) -> type[Any] | None:
    try:
        if (
            module_name == "keepercommander.commands.automator"
            or module_name.startswith("keepercommander.commands.automator.")
        ) and module_name not in sys.modules:
            try:
                import_module("keepercommander.commands.enterprise")
            except ImportError:
                pass
        module = import_module(module_name)
        cls = getattr(module, class_name)
    except Exception:  # noqa: BLE001 - intentional broad catch: optional Commander command probe
        return None
    return cls if isinstance(cls, type) else None


def _command_parser(command_cls: type[Any]) -> Any | None:
    try:
        command = command_cls()
        return command.get_parser()
    except Exception:  # noqa: BLE001 - intentional broad catch: optional Commander parser probe
        return getattr(command_cls, "parser", None)


def _parser_actions(parser: Any) -> list[Any]:
    return list(getattr(parser, "_actions", ()) or ())


def _parser_has_option(parser: Any, option: str) -> bool:
    return any(
        option in (getattr(action, "option_strings", ()) or ())
        for action in _parser_actions(parser)
    )


def _parser_choice_contains(parser: Any, dest: str, choice: str) -> bool:
    for action in _parser_actions(parser):
        if getattr(action, "dest", None) != dest:
            continue
        choices = getattr(action, "choices", None)
        return choices is None or choice in choices
    return False


def _subcommand_names(command: Any) -> set[str]:
    for attr in ("_commands", "subcommands", "commands"):
        commands = getattr(command, attr, None)
        keys = getattr(commands, "keys", None)
        if callable(keys):
            return {str(key) for key in keys()}
    return set()


def supports_pam_project_export() -> bool:
    """Probe the imported package for native ``pam project export`` support.

    This inspects the installed ``keepercommander`` Python package, not the
    standalone ``keeper`` binary on PATH. Use :func:`keeper_binary_version` and
    :func:`has_version_mismatch` when callers need binary-side diagnostics.
    """
    candidates = (
        ("keepercommander.commands.pam_import.export", "PAMProjectExportCommand"),
        ("keepercommander.commands.pam.project", "PAMProjectExportCommand"),
    )
    return any(
        _command_class(module_name, class_name) is not None
        for module_name, class_name in candidates
    )


def supports_rotation_info_json() -> bool:
    """Probe the imported package for ``pam rotation info --format=json`` support.

    This inspects the installed ``keepercommander`` Python package parser, not
    the standalone ``keeper`` binary on PATH. Use :func:`keeper_binary_version`
    and :func:`has_version_mismatch` when callers need binary-side diagnostics.
    """
    candidates = (
        ("keepercommander.commands.discoveryrotation", "PAMRouterGetRotationInfo"),
        ("keepercommander.commands.discoveryrotation_v1", "PAMRouterGetRotationInfo"),
        ("keepercommander.commands.pam.rotation", "PAMRouterGetRotationInfo"),
    )
    for module_name, class_name in candidates:
        command_cls = _command_class(module_name, class_name)
        if command_cls is None:
            continue
        parser = _command_parser(command_cls)
        if parser is None:
            continue
        if _parser_has_option(parser, "--record-uid") and _parser_choice_contains(
            parser, "format", "json"
        ):
            return True
    return False


@lru_cache(maxsize=1)
def supports_pam_connection_ai() -> bool:
    """Probe the imported package for ``pam connection ai`` support (18.0.9+)."""
    if get_commander_version() < (18, 0, 9):
        return False
    command_cls = _command_class(
        "keepercommander.commands.tunnel_and_connections", "PAMConnectionAiCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return (
        _parser_has_option(parser, "--configuration")
        and _parser_has_option(parser, "--enabled")
        and _parser_has_option(parser, "--session-terminate")
    )


@lru_cache(maxsize=1)
def supports_pam_project_kcm_commands() -> bool:
    """Probe the imported package for ``pam project kcm-import`` and ``kcm-cleanup``."""
    if get_commander_version() < (18, 0, 9):
        return False
    import_cls = _command_class(
        "keepercommander.commands.pam_import.kcm_import", "PAMProjectKCMImportCommand"
    )
    cleanup_cls = _command_class(
        "keepercommander.commands.pam_import.kcm_import", "PAMProjectKCMCleanupCommand"
    )
    if import_cls is None or cleanup_cls is None:
        return False
    import_parser = _command_parser(import_cls)
    cleanup_parser = _command_parser(cleanup_cls)
    if import_parser is None or cleanup_parser is None:
        return False
    return (
        _parser_has_option(import_parser, "--db-host")
        and _parser_has_option(import_parser, "--output")
        and _parser_has_option(cleanup_parser, "--config")
    )


def supports_pam_project_cyberark_import() -> bool:
    """Probe the imported package for ``pam project cyberark-import`` support."""
    command_cls = _command_class(
        "keepercommander.commands.pam_import.cyberark_import", "CyberArkPAMImportCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    dests = {getattr(action, "dest", None) for action in _parser_actions(parser)}
    return (
        "server" in dests
        and _parser_has_option(parser, "--config")
        and _parser_has_option(parser, "--gateway")
        and _parser_has_option(parser, "--folder-mode")
        and _parser_has_option(parser, "--dry-run")
    )


def supports_pam_project_cyberark_commands() -> bool:
    """Compatibility alias for CyberArk PAM project helper support."""
    return supports_pam_project_cyberark_import()


def supports_pam_config_github() -> bool:
    """Probe the imported package for GitHub PAM configuration support."""
    if get_commander_version() < (18, 0, 12):
        return False
    command_cls = _command_class(
        "keepercommander.commands.discoveryrotation", "PAMConfigurationNewCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return (
        (
            _parser_choice_contains(parser, "environment", "github")
            or _parser_choice_contains(parser, "config_type", "github")
        )
        and _parser_has_option(parser, "--github-id")
        and _parser_has_option(parser, "--personal-access-token")
        and _parser_has_option(parser, "--github-base-url")
    )


def supports_pam_config_hashicorp() -> bool:
    """Probe the imported package for HashiCorp PAM configuration support (18.1.6+)."""
    if get_commander_version() < (18, 1, 6):
        return False
    command_cls = _command_class(
        "keepercommander.commands.discoveryrotation", "PAMConfigurationNewCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return (
        (
            _parser_choice_contains(parser, "environment", "hashicorp")
            or _parser_choice_contains(parser, "config_type", "hashicorp")
        )
        and _parser_has_option(parser, "--hashicorp-id")
        and _parser_has_option(parser, "--vault-base-url")
    )


def supports_pam_cnapp_commands() -> bool:
    """Probe the imported package for the ``pam cnapp`` config/queue command tree."""
    root_cls = _command_class("keepercommander.commands.pam.cnapp_commands", "PAMCnappCommand")
    config_cls = _command_class(
        "keepercommander.commands.pam.cnapp_commands", "PAMCnappConfigCommand"
    )
    queue_cls = _command_class(
        "keepercommander.commands.pam.cnapp_commands", "PAMCnappQueueCommand"
    )
    if root_cls is None or config_cls is None or queue_cls is None:
        return False

    try:
        root_commands = _subcommand_names(root_cls())
        config_commands = _subcommand_names(config_cls())
        queue_commands = _subcommand_names(queue_cls())
    except Exception:  # noqa: BLE001 - optional Commander group probe
        return False

    return (
        {"config", "queue"} <= root_commands
        and {"set", "read", "delete"} <= config_commands
        and {"list", "remediate", "set-status"} <= queue_commands
    )


def supports_notification_center_commands() -> bool:
    """Probe the imported package for Commander 18.1.9 Notification Center commands (KA-7597)."""
    root_cls = _command_class("keepercommander.commands.notification", "NotificationCommand")
    list_cls = _command_class("keepercommander.commands.notification", "NotificationListCommand")
    approve_cls = _command_class(
        "keepercommander.commands.notification", "NotificationApproveCommand"
    )
    deny_cls = _command_class("keepercommander.commands.notification", "NotificationDenyCommand")
    if root_cls is None or list_cls is None or approve_cls is None or deny_cls is None:
        return False
    try:
        subcommands = _subcommand_names(root_cls())
    except Exception:  # noqa: BLE001
        return False
    return {"list", "approve", "deny"} <= subcommands


def supports_nhi_report_command() -> bool:
    """Probe the imported package for ``nhi-report`` command support (KPAM-1776)."""
    cmd_cls = _command_class("keepercommander.commands.nhi_report", "NhiReportCommand")
    if cmd_cls is None:
        return False
    parser = _command_parser(cmd_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--format") and _parser_choice_contains(
        parser, "format", "json"
    )


def supports_nested_share_folder_commands() -> bool:
    """Probe the imported package for nested shared-folder command support."""
    if get_commander_version() < (18, 0, 12):
        return False
    list_cls = _command_class(
        "keepercommander.commands.nested_share_folder.folder_commands",
        "NestedShareFolderListCommand",
    )
    mkdir_cls = _command_class(
        "keepercommander.commands.nested_share_folder.folder_commands",
        "NestedShareFolderMkdirCommand",
    )
    if list_cls is None or mkdir_cls is None:
        return False
    list_parser = _command_parser(list_cls)
    mkdir_parser = _command_parser(mkdir_cls)
    if list_parser is None or mkdir_parser is None:
        return False
    return _parser_choice_contains(list_parser, "format", "json") and _parser_has_option(
        mkdir_parser, "--no-inherit"
    )


def supports_nsf_move() -> bool:
    """Probe the imported package for ``nsf-move`` support (18.1.5+)."""
    if get_commander_version() < (18, 1, 5):
        return False
    command_cls = _command_class(
        "keepercommander.commands.nested_share_folder.folder_commands", "NestedSharedMoveCommander"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--src") and _parser_has_option(parser, "--dst")


def supports_export_owned_only() -> bool:
    """Probe the imported package for ``export --owned-only`` support (18.1.2+)."""
    if get_commander_version() < (18, 1, 2):
        return False
    command_cls = _command_class("keepercommander.importer.commands", "RecordExportCommand")
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--owned-only")


def supports_tunnel_keeper_proxy() -> bool:
    """Probe the imported package for ``pam tunnel edit --keeper-proxy`` support (18.1.6+)."""
    if get_commander_version() < (18, 1, 6):
        return False
    command_cls = _command_class(
        "keepercommander.commands.tunnel_and_connections", "PAMTunnelEditCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--keeper-proxy")


def supports_nsf_convert() -> bool:
    """Probe the imported package for ``nsf-convert`` support (18.1.7+)."""
    if get_commander_version() < (18, 1, 7):
        return False
    command_cls = None
    for module_name in (
        "keepercommander.commands.nested_share_folder",
        "keepercommander.commands.nested_share_folder.conversion.conversion_commands",
        "keepercommander.commands.nested_share_folder.conversion_commands",
    ):
        command_cls = _command_class(module_name, "NestedShareConvertCommand")
        if command_cls is not None:
            break
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--folder") and _parser_has_option(parser, "--force")


def supports_nsf_convert_folder() -> bool:
    """Probe the imported package for ``nsf-convert-folder`` support (18.1.11+, KC-1530)."""
    if get_commander_version() < (18, 1, 11):
        return False
    command_cls = None
    for module_name in (
        "keepercommander.commands.nested_share_folder",
        "keepercommander.commands.nested_share_folder.conversion.conversion_commands",
        "keepercommander.commands.nested_share_folder.conversion.folder_conversion",
    ):
        command_cls = _command_class(module_name, "NestedShareFolderConvertCommand")
        if command_cls is not None:
            break
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return (
        _parser_has_option(parser, "--folder")
        and _parser_has_option(parser, "--force")
        and _parser_has_option(parser, "--dry-run")
        and _parser_has_option(parser, "--retry")
    )


def supports_apply_membership_pam_project() -> bool:
    """Probe the imported package for ``apply-membership --pam-project/--safes/--list-safes`` (18.1.10+)."""
    if get_commander_version() < (18, 1, 10):
        return False
    command_cls = _command_class("keepercommander.importer.commands", "ApplyMembershipCommand")
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return (
        _parser_has_option(parser, "--pam-project")
        and _parser_has_option(parser, "--safes")
        and _parser_has_option(parser, "--list-safes")
    )


def supports_export_include_empty_folders() -> bool:
    """Probe the imported package for ``export --include-empty-folders`` support (18.1.10+)."""
    if get_commander_version() < (18, 1, 10):
        return False
    command_cls = _command_class("keepercommander.importer.commands", "RecordExportCommand")
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--include-empty-folders")


def supports_ksm_federated_clients() -> bool:
    """Probe the imported package for federated OIDC KSM client creation (18.1.11+, PR #2536)."""
    if get_commander_version() < (18, 1, 11):
        return False
    command_cls = _command_class("keepercommander.commands.ksm", "KSMCommand")
    if command_cls is None:
        return False
    if not callable(getattr(command_cls, "add_federated_client", None)):
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return (
        _parser_has_option(parser, "--federated")
        and _parser_has_option(parser, "--oidc-issuer")
        and _parser_has_option(parser, "--oidc-subject")
        and _parser_has_option(parser, "--access-type")
    )


def supports_service_mode_federated_login() -> bool:
    """Probe the imported package for Service Mode OIDC federated login (18.1.11+)."""
    if get_commander_version() < (18, 1, 11):
        return False
    try:
        mod = import_module("keepercommander.federated_login")
    except Exception:  # noqa: BLE001 - optional Commander module probe
        return False
    federated_cls = getattr(mod, "FederatedLogin", None)
    return isinstance(federated_cls, type) and callable(getattr(mod, "from_environment", None))


def supports_login_skip_scan() -> bool:
    """Probe the imported package for ``login --skip-scan`` support (18.1.11+, KC-1480)."""
    if get_commander_version() < (18, 1, 11):
        return False
    command_cls = _command_class("keepercommander.commands.utils", "LoginCommand")
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--skip-scan")


def supports_rbi_allow_supply_user() -> bool:
    """Probe the imported package for ``pam rbi edit --allow-supply-user`` support (18.1.9+)."""
    if get_commander_version() < (18, 1, 9):
        return False
    command_cls = _command_class(
        "keepercommander.commands.tunnel_and_connections", "PAMRbiEditCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--allow-supply-user")


def supports_rbi_clipboard_buffer_size() -> bool:
    """Probe the imported package for ``pam rbi edit --clipboard-buffer-size`` support (18.1.9+)."""
    if get_commander_version() < (18, 1, 9):
        return False
    command_cls = _command_class(
        "keepercommander.commands.tunnel_and_connections", "PAMRbiEditCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--clipboard-buffer-size")


def supports_rbi_url_flag() -> bool:
    """Probe the imported package for ``pam rbi edit --url`` support (18.2.0+)."""
    if get_commander_version() < (18, 2, 0):
        return False
    command_cls = _command_class(
        "keepercommander.commands.tunnel_and_connections", "PAMRbiEditCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--url")


def supports_connection_extended_flags() -> bool:
    """Probe for extended ``pam connection edit`` flags added in Commander 18.2.0+."""
    if get_commander_version() < (18, 2, 0):
        return False
    command_cls = _command_class(
        "keepercommander.commands.tunnel_and_connections", "PAMConnectionEditCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return all(
        _parser_has_option(parser, flag)
        for flag in (
            "--allow-copy",
            "--allow-paste",
            "--sftp",
            "--ignore-server-cert",
            "--security-mode",
        )
    )


def supports_ksm_client_lock() -> bool:
    """Probe for ``secrets-manager client lock``/``unlock`` support (18.2.0+)."""
    if get_commander_version() < (18, 2, 0):
        return False
    command_cls = _command_class("keepercommander.commands.ksm", "KSMCommand")
    if command_cls is None:
        return False
    return callable(getattr(command_cls, "set_app_client_locked", None))


def supports_ksm_app_user_team() -> bool:
    """Probe for ``secrets-manager app-user``/``app-team`` sharing support (18.2.0+)."""
    if get_commander_version() < (18, 2, 0):
        return False
    command_cls = _command_class("keepercommander.commands.ksm", "KSMCommand")
    if command_cls is None:
        return False
    return callable(getattr(command_cls, "add_app_user", None)) and callable(
        getattr(command_cls, "add_app_team", None)
    )


def supports_ai_agent_enforcements() -> bool:
    """Probe ``keepercommander.constants.ENFORCEMENTS`` for 18.2.0+ AI/geo-IP keys."""
    if get_commander_version() < (18, 2, 0):
        return False
    try:
        constants = import_module("keepercommander.constants")
    except Exception:  # noqa: BLE001
        return False
    enforcements = getattr(constants, "ENFORCEMENTS", None)
    if not isinstance(enforcements, dict):
        return False
    return "allow_ai_agent_access" in enforcements and "ip_gold_list" in enforcements


def supports_rdp_drive_redirection_path() -> bool:
    """Probe the imported package for RDP ``drive_redirection_path`` support (18.1.9+)."""
    if get_commander_version() < (18, 1, 9):
        return False
    model_cls = _command_class("keepercommander.commands.pam_import.base", "ConnectionSettingsRDP")
    if model_cls is None:
        return False
    for attr in ("model_fields", "__fields__", "__annotations__"):
        fields = getattr(model_cls, attr, None)
        if isinstance(fields, dict) and (
            "drive_redirection_path" in fields or "driveRedirectionPath" in fields
        ):
            return True
    try:
        sig = inspect.signature(model_cls.__init__)
        if "driveRedirectionPath" in sig.parameters or "drive_redirection_path" in sig.parameters:
            return True
    except (TypeError, ValueError):
        pass
    try:
        instance = model_cls()
        return hasattr(instance, "driveRedirectionPath") or hasattr(
            instance, "drive_redirection_path"
        )
    except Exception:  # noqa: BLE001 - defensive fallback for optional Commander class init
        return False


def supports_pam_project_extend_folders() -> bool:
    """Probe the imported package for ``pam project extend --resources-folder/--users-folder`` (18.1.9+)."""
    if get_commander_version() < (18, 1, 9):
        return False
    command_cls = _command_class(
        "keepercommander.commands.pam_import.extend", "PAMProjectExtendCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--resources-folder") and _parser_has_option(
        parser, "--users-folder"
    )


def supports_uss_object_storage_bucket() -> bool:
    """Probe the imported package for ``pam action uss config add --object-storage-bucket`` (18.1.9+)."""
    if get_commander_version() < (18, 1, 9):
        return False
    command_cls = _command_class(
        "keepercommander.commands.universalsecretsync", "PAMUniversalSyncConfigAddCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        return False
    return _parser_has_option(parser, "--object-storage-bucket")


def supports_saas_config_format_json() -> bool:
    """Probe the imported package for ``pam action saas config --format json`` (18.1.9+)."""
    if get_commander_version() < (18, 1, 9):
        return False
    command_cls = _command_class(
        "keepercommander.commands.pam_saas.config", "PAMActionSaasConfigCommand"
    )
    if command_cls is None:
        return False
    parser = _command_parser(command_cls)
    if parser is None:
        if (
            getattr(command_cls, "get_parser", None) is None
            and getattr(command_cls, "parser", None) is None
        ):
            return get_commander_version() >= (18, 1, 9)
        return False
    return _parser_has_option(parser, "--format") and _parser_choice_contains(
        parser, "format", "json"
    )


def supports_secrets_manager_token_add() -> bool:
    """Probe the imported package for ``secrets-manager token add <app_uid>``.

    This inspects the installed ``keepercommander`` Python package command
    registry/source, not the standalone ``keeper`` binary on PATH. Use
    :func:`keeper_binary_version` and :func:`has_version_mismatch` when callers
    need binary-side diagnostics.
    """
    try:
        module = import_module("keepercommander.commands.ksm")
    except Exception:  # noqa: BLE001 - intentional broad catch: optional Commander KSM probe
        return False
    command_cls = getattr(module, "KSMCommand", None)
    if not isinstance(command_cls, type):
        return False

    parser = _command_parser(command_cls)
    if parser is None:
        return False

    command_help = ""
    for action in _parser_actions(parser):
        if getattr(action, "dest", None) == "command":
            command_help = str(getattr(action, "help", "") or "")
            break
    help_text = f"{command_help}\n{getattr(module, 'available_ksm_commands', '')}".casefold()
    if "token add" not in help_text:
        return False

    try:
        execute_source = inspect.getsource(cast(Any, command_cls).execute).casefold()
    except (OSError, TypeError):
        return True
    return "token" in execute_source and "add" in execute_source and "add_client" in execute_source


def supports_secrets_manager_usage_report() -> bool:
    """Probe the imported package for native ``secrets-manager usage`` JSON reports."""
    try:
        module = import_module("keepercommander.commands.ksm")
    except Exception:  # noqa: BLE001 - intentional broad catch: optional Commander KSM probe
        return False
    command_cls = getattr(module, "KSMCommand", None)
    if not isinstance(command_cls, type):
        return False

    parser = _command_parser(command_cls)
    usage_parser = getattr(module, "ksm_usage_parser", None)
    if parser is None or usage_parser is None:
        return False

    command_help = ""
    for action in _parser_actions(parser):
        if getattr(action, "dest", None) == "command":
            command_help = str(getattr(action, "help", "") or "")
            break
    help_text = f"{command_help}\n{getattr(module, 'available_ksm_commands', '')}".casefold()
    if "usage" not in help_text:
        return False
    if not hasattr(command_cls, "execute_usage"):
        return False
    return _parser_choice_contains(usage_parser, "format", "json")


def v18_rotation_info_json() -> bool:
    """Compatibility alias for :func:`supports_rotation_info_json`."""
    return supports_rotation_info_json()


def v18_sm_token_add() -> bool:
    """Compatibility alias for :func:`supports_secrets_manager_token_add`."""
    return supports_secrets_manager_token_add()


def v18_project_import_server_dedup() -> bool:
    """pam project import server-side uid dedup guard (PR #2005)."""
    return v18_or_later()


def v18_project_export_native() -> bool:
    """Compatibility alias for :func:`supports_pam_project_export`."""
    return supports_pam_project_export()


def v18_project_cyberark_import() -> bool:
    """Compatibility alias for :func:`supports_pam_project_cyberark_import`."""
    return supports_pam_project_cyberark_import()


def v18_pam_cnapp_commands() -> bool:
    """Compatibility alias for :func:`supports_pam_cnapp_commands`."""
    return supports_pam_cnapp_commands()


def supports_pam_cnapp() -> bool:
    """Compatibility alias for :func:`supports_pam_cnapp_commands`."""
    return supports_pam_cnapp_commands()


def v18_sm_usage_report() -> bool:
    """Compatibility alias for :func:`supports_secrets_manager_usage_report`."""
    return supports_secrets_manager_usage_report()


@lru_cache(maxsize=1)
def supports_tree_format_json_shares() -> bool:
    """True when ``keeper tree --format json`` returns share permissions.

    First tagged in Commander ``18.0.14`` and included in the published
    ``18.1.0`` pin. Detection:

    1. ``KEEPER_MANIFEST_PREVIEW_TREE_JSON=1`` forces True (lab tip install).
    2. Else ``keeper tree --help`` must mention ``--format``, ``json``, and
       share ``permission`` / ``nsf-shares`` (tagged release or preview tip).
    """
    if os.environ.get("KEEPER_MANIFEST_PREVIEW_TREE_JSON") == "1":
        return True
    if get_commander_version() < (18, 0, 14):
        return False
    binary = shutil.which("keeper")
    if not binary:
        return False
    binary = os.path.abspath(binary)
    try:
        with private_child_cwd() as cwd:
            result = subprocess.run(
                [binary, "tree", "--help"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
                cwd=cwd,
                env=child_env_for_private_cwd(),
            )
    except (OSError, subprocess.SubprocessError):
        return False
    help_text = f"{result.stdout or ''}\n{result.stderr or ''}".casefold()
    has_format_json = "--format" in help_text and "json" in help_text
    has_share_perms = (
        "permission" in help_text
        or "nsf-shares" in help_text
        or "--nsf-shares" in help_text
        or "--shares" in help_text
    )
    return has_format_json and has_share_perms


def _proto_message_has_fields(
    mod: Any,
    msg_name: str,
    required_fields: tuple[str, ...],
) -> bool:
    msg = getattr(mod, msg_name, None)
    desc = getattr(msg, "DESCRIPTOR", None)
    fields = getattr(desc, "fields_by_name", None)
    if fields is None:
        return False
    try:
        return all(field in fields for field in required_fields)
    except TypeError:
        return False


def supports_proto_api_request() -> bool:
    """Probe the imported package for consumed ``APIRequest_pb2`` messages, fields, and enums."""
    try:
        mod = import_module("keepercommander.proto.APIRequest_pb2")
    except Exception:  # noqa: BLE001
        return False
    return (
        hasattr(mod, "TWO_FA_CT_TOTP")
        and _proto_message_has_fields(
            mod,
            "GetApplicationsSummaryResponse",
            ("applicationSummary",),
        )
        and _proto_message_has_fields(mod, "GetAppInfoRequest", ("appRecordUid",))
        and _proto_message_has_fields(mod, "GetAppInfoResponse", ("appInfo",))
        and _proto_message_has_fields(
            mod,
            "TwoFactorAddRequest",
            ("channelType", "channel_uid"),
        )
        and _proto_message_has_fields(
            mod,
            "TwoFactorValidateRequest",
            ("channel_uid", "value"),
        )
    )


def supports_proto_enterprise() -> bool:
    """Probe the imported package for consumed ``enterprise_pb2`` device approval messages/fields."""
    try:
        mod = import_module("keepercommander.proto.enterprise_pb2")
    except Exception:  # noqa: BLE001
        return False
    return (
        _proto_message_has_fields(mod, "ApproveUserDevicesRequest", ("deviceRequests",))
        and _proto_message_has_fields(
            mod,
            "ApproveUserDeviceRequest",
            (
                "encryptedDeviceToken",
                "encryptedDeviceDataKey",
                "enterpriseUserId",
                "denyApproval",
            ),
        )
        and _proto_message_has_fields(mod, "ApproveUserDevicesResponse", ("deviceResponses",))
        and _proto_message_has_fields(
            mod,
            "ApproveUserDeviceResponse",
            ("enterpriseUserId", "encryptedDeviceToken", "failed", "message"),
        )
    )


def supports_proto_pam() -> bool:
    """Probe the imported package for consumed ``pam_pb2`` rotation schedule messages/fields."""
    try:
        mod = import_module("keepercommander.proto.pam_pb2")
    except Exception:  # noqa: BLE001
        return False
    return (
        _proto_message_has_fields(mod, "PAMGenericUidsRequest", ("uids",))
        and _proto_message_has_fields(mod, "PAMRotationSchedulesResponse", ("schedules",))
        and _proto_message_has_fields(
            mod,
            "PAMRotationSchedule",
            ("recordUid", "scheduleData"),
        )
    )


def _sdk_package_importable() -> bool:
    try:
        return import_module("keepercommander") is not None
    except Exception:  # noqa: BLE001
        return False


def build_commander_capability_profile(provider: str = "commander") -> CapabilityProfile:
    """Build a runtime :class:`CapabilityProfile` from real imported-package probes.

    Positive SDK capabilities derive exclusively from imported ``keepercommander``
    modules, parsers, and protobuf descriptors when the package version is within
    the supported ``>=18.0.0,<19`` window. Standalone ``keeper`` binary version
    remains strictly diagnostic.
    """
    pkg_ver = commander_version()
    ver_tuple = parse_semver_tuple(pkg_ver) or (0, 0, 0)
    bin_ver = keeper_binary_version()
    sdk_caps: set[str] = set()

    if (18, 0, 0) <= ver_tuple < (19, 0, 0) and _sdk_package_importable():
        sdk_caps.add("sdk_installed")
        probe_table: tuple[tuple[str, Any], ...] = (
            ("pam_project_export", supports_pam_project_export),
            ("rotation_info_json", supports_rotation_info_json),
            ("pam_connection_ai", supports_pam_connection_ai),
            ("pam_project_kcm_commands", supports_pam_project_kcm_commands),
            ("pam_project_cyberark_import", supports_pam_project_cyberark_import),
            ("pam_config_github", supports_pam_config_github),
            ("pam_config_hashicorp", supports_pam_config_hashicorp),
            ("pam_cnapp", supports_pam_cnapp_commands),
            ("notification_center", supports_notification_center_commands),
            ("nhi_report", supports_nhi_report_command),
            ("nested_share_folder", supports_nested_share_folder_commands),
            ("nsf_move", supports_nsf_move),
            ("nsf_convert", supports_nsf_convert),
            ("nsf_convert_folder", supports_nsf_convert_folder),
            ("export_owned_only", supports_export_owned_only),
            ("export_include_empty_folders", supports_export_include_empty_folders),
            ("apply_membership_pam_project", supports_apply_membership_pam_project),
            ("ksm_federated_clients", supports_ksm_federated_clients),
            ("service_mode_federated_login", supports_service_mode_federated_login),
            ("login_skip_scan", supports_login_skip_scan),
            ("tunnel_keeper_proxy", supports_tunnel_keeper_proxy),
            ("rbi_allow_supply_user", supports_rbi_allow_supply_user),
            ("rbi_clipboard_buffer_size", supports_rbi_clipboard_buffer_size),
            ("rbi_url_flag", supports_rbi_url_flag),
            ("connection_extended_flags", supports_connection_extended_flags),
            ("ksm_client_lock", supports_ksm_client_lock),
            ("ksm_app_user_team", supports_ksm_app_user_team),
            ("ai_agent_enforcements", supports_ai_agent_enforcements),
            ("rdp_drive_redirection_path", supports_rdp_drive_redirection_path),
            ("pam_project_extend_folders", supports_pam_project_extend_folders),
            ("uss_object_storage_bucket", supports_uss_object_storage_bucket),
            ("saas_config_format_json", supports_saas_config_format_json),
            ("secrets_manager_token_add", supports_secrets_manager_token_add),
            ("secrets_manager_usage_report", supports_secrets_manager_usage_report),
            ("proto_api_request", supports_proto_api_request),
            ("proto_enterprise", supports_proto_enterprise),
            ("proto_pam", supports_proto_pam),
        )
        for cap_name, probe_fn in probe_table:
            try:
                if bool(probe_fn()):
                    sdk_caps.add(cap_name)
            except Exception:  # noqa: BLE001
                continue

    return CapabilityProfile(
        provider=provider,
        package_version=pkg_ver,
        version_tuple=ver_tuple,
        sdk_capabilities=frozenset(sdk_caps),
        binary_version=bin_ver,
    )
