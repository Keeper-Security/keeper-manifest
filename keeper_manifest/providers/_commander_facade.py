"""Typed lazy import facade for Commander SDK touchpoints."""

from __future__ import annotations

import sys
from types import ModuleType
from typing import Any, Protocol, cast

from keeper_manifest.core.errors import CapabilityError

_INSTALL_COMMANDER = "pip install 'keepercommander>=18.0.0,<19'"


class CommanderCommand(Protocol):
    def execute(self, params: Any, **kwargs: Any) -> Any: ...


def commander_module(module_name: str) -> ModuleType:
    try:
        __import__(module_name)
        module = sys.modules[module_name]
    except ImportError as exc:
        raise CapabilityError(
            reason=f"{module_name} unavailable: {type(exc).__name__}: {exc}",
            next_action=_INSTALL_COMMANDER,
        ) from exc
    # No isinstance(ModuleType) check on purpose: tests legitimately install
    # SimpleNamespace fakes in sys.modules, and attribute access is all the
    # callers need.
    return cast("ModuleType", module)


def commander_attr(module_name: str, attr_name: str) -> Any:
    module = commander_module(module_name)
    try:
        return getattr(module, attr_name)
    except AttributeError as exc:
        raise CapabilityError(
            reason=f"{module_name}.{attr_name} is unavailable",
            next_action="upgrade keepercommander to a version that provides this command",
        ) from exc


def keeper_api_module() -> ModuleType:
    return commander_module("keepercommander.api")


def keeper_vault_module() -> ModuleType:
    return commander_module("keepercommander.vault")


def keeper_utils_module() -> ModuleType:
    return commander_module("keepercommander.utils")


def keeper_record_management_module() -> ModuleType:
    return commander_module("keepercommander.record_management")


def keeper_subfolder_module() -> ModuleType:
    return commander_module("keepercommander.subfolder")


def keeper_params_class() -> type[Any]:
    return cast("type[Any]", commander_attr("keepercommander.params", "KeeperParams"))


def record_add_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.recordv3", "RecordAddCommand"),
    )


def record_edit_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.recordv3", "RecordEditCommand"),
    )


def record_remove_command_class() -> type[CommanderCommand]:
    try:
        return cast(
            "type[CommanderCommand]",
            commander_attr("keepercommander.commands.base", "RecordRemoveCommand"),
        )
    except CapabilityError:
        return cast(
            "type[CommanderCommand]",
            commander_attr("keepercommander.commands.record", "RecordRemoveCommand"),
        )


def ksm_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]", commander_attr("keepercommander.commands.ksm", "KSMCommand")
    )


def pam_project_import_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.pam_import.edit", "PAMProjectImportCommand"),
    )


def pam_project_extend_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.pam_import.extend", "PAMProjectExtendCommand"),
    )


def pam_project_kcm_import_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr(
            "keepercommander.commands.pam_import.kcm_import", "PAMProjectKCMImportCommand"
        ),
    )


def pam_project_kcm_cleanup_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr(
            "keepercommander.commands.pam_import.kcm_import", "PAMProjectKCMCleanupCommand"
        ),
    )


def pam_gateway_list_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.discoveryrotation", "PAMGatewayListCommand"),
    )


def tunnel_get_keeper_tokens() -> Any:
    return commander_attr(
        "keepercommander.commands.tunnel.port_forward.tunnel_helpers",
        "get_keeper_tokens",
    )


def tunnel_dag_class() -> type[Any]:
    return cast(
        "type[Any]",
        commander_attr("keepercommander.commands.tunnel.port_forward.TunnelGraph", "TunnelDAG"),
    )


def pam_action_saas_set_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.pam_saas.set", "PAMActionSaasSetCommand"),
    )


def pam_action_saas_remove_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.pam_saas.remove", "PAMActionSaasRemoveCommand"),
    )


def enterprise_node_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.enterprise", "EnterpriseNodeCommand"),
    )


def enterprise_role_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.enterprise", "EnterpriseRoleCommand"),
    )


def enterprise_team_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.enterprise", "EnterpriseTeamCommand"),
    )


def enterprise_user_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.enterprise", "EnterpriseUserCommand"),
    )


def scim_push_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.scim", "ScimPushCommand"),
    )


def scim_list_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.scim", "ScimListCommand"),
    )


def share_record_command_class() -> type[CommanderCommand]:
    return cast(
        "type[CommanderCommand]",
        commander_attr("keepercommander.commands.register", "ShareRecordCommand"),
    )
