"""Typed lazy import facade for Commander SDK touchpoints."""

from __future__ import annotations

import importlib
import sys
from types import ModuleType
from typing import Any, Protocol, cast

from keeper_manifest.core.errors import CapabilityError

_INSTALL_COMMANDER = "pip install 'keepercommander>=18.0.0,<19'"


class CommanderCommand(Protocol):
    def execute(self, params: Any, **kwargs: Any) -> Any: ...
    def get_parser(self) -> Any: ...


class KSMCommandProtocol(CommanderCommand, Protocol):
    @staticmethod
    def add_app_share(*args: Any, **kwargs: Any) -> Any: ...
    @staticmethod
    def update_app_share(*args: Any, **kwargs: Any) -> Any: ...
    @staticmethod
    def remove_share(*args: Any, **kwargs: Any) -> Any: ...
    @staticmethod
    def print_all_apps_records(*args: Any, **kwargs: Any) -> Any: ...


def import_commander_module(module_name: str) -> ModuleType:
    """Import *module_name* without wrapping ``ImportError`` (for fallback probes)."""
    module = importlib.import_module(module_name)
    if module is None:
        raise ModuleNotFoundError(f"No module named {module_name!r}", name=module_name)
    # No isinstance(ModuleType) check on purpose: tests legitimately install
    # SimpleNamespace fakes in sys.modules, and attribute access is all the
    # callers need.
    return cast("ModuleType", module)


def import_commander_attr(module_name: str, attr_name: str) -> Any:
    """Resolve ``from <module_name> import <attr_name>`` without wrapping exceptions."""
    module = import_commander_module(module_name)
    if hasattr(module, attr_name):
        return getattr(module, attr_name)
    sub_name = f"{module_name}.{attr_name}"
    if sub_name in sys.modules and sys.modules[sub_name] is None:
        raise ModuleNotFoundError(
            f"import of {sub_name} halted; None in sys.modules", name=sub_name
        )
    try:
        return import_commander_module(sub_name)
    except ImportError as exc:
        import importlib.util  # noqa: PLC0415

        spec = None
        try:
            spec = importlib.util.find_spec(sub_name)
        except (ImportError, ValueError):
            spec = None
        if spec is not None or not (isinstance(exc, ModuleNotFoundError) and exc.name == sub_name):
            raise
        raise AttributeError(f"module {module_name!r} has no attribute {attr_name!r}") from exc


def commander_module(module_name: str) -> ModuleType:
    try:
        return import_commander_module(module_name)
    except ImportError as exc:
        raise CapabilityError(
            reason=f"{module_name} unavailable: {type(exc).__name__}: {exc}",
            next_action=_INSTALL_COMMANDER,
        ) from exc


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


def ksm_command_class() -> type[KSMCommandProtocol]:
    return cast(
        "type[KSMCommandProtocol]", commander_attr("keepercommander.commands.ksm", "KSMCommand")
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
