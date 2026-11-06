"""CyberArk PAM resource hydration bridge delegating to Commander ``pam project cyberark-import`` (KC-1246 / MM-18).

Instead of maintaining separate CyberArk mapping logic in ``keeper-manifest``,
this module delegates PAM resource and user hydration directly to Commander
18.1.9's native :class:`keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand`.
"""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
from typing import Any

import click
import yaml

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.migrate.output import write_private_text
from keeper_manifest.providers.commander_version import supports_pam_project_cyberark_import

_CYBERARK_CMD_MODULE = "keepercommander.commands.pam_import.cyberark_import"
_CYBERARK_CMD_CLASS = "CyberArkPAMImportCommand"


def build_cyberark_import_kwargs(
    *,
    server: str,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    auth_method: str | None = None,
    config: str | None = None,
    gateway: str | None = None,
    folder_mode: str = "single",
    shared_folder: str | None = None,
    safe_filter: str | None = None,
    platform_filter: str | None = None,
    resources_only: bool = False,
    users_only: bool = False,
    skip_machines: bool = False,
    skip_databases: bool = False,
    skip_directories: bool = False,
    include_disabled: bool = False,
    dry_run: bool = False,
    verbose: bool = False,
    verify_ssl: bool = True,
    timeout: int = 30,
    concurrency: int = 5,
) -> dict[str, Any]:
    """Construct exact keyword arguments for ``CyberArkPAMImportCommand.execute``."""
    kwargs: dict[str, Any] = {
        "server": server,
        "folder_mode": folder_mode,
        "resources_only": resources_only,
        "users_only": users_only,
        "skip_machines": skip_machines,
        "skip_databases": skip_databases,
        "skip_directories": skip_directories,
        "include_disabled": include_disabled,
        "dry_run": dry_run,
        "verbose": verbose,
        "verify_ssl": verify_ssl,
        "timeout": timeout,
        "concurrency": concurrency,
    }
    if username:
        kwargs["username"] = username
    if password:
        kwargs["password"] = password
    if api_key:
        kwargs["api_key"] = api_key
    if auth_method:
        kwargs["auth_method"] = auth_method
    if config:
        kwargs["config"] = config
    if gateway:
        kwargs["gateway"] = gateway
    if shared_folder:
        kwargs["shared_folder"] = shared_folder
    if safe_filter:
        kwargs["safe_filter"] = safe_filter
    if platform_filter:
        kwargs["platform_filter"] = platform_filter
    return kwargs


def delegate_cyberark_pam_import(
    params: Any,
    **kwargs: Any,
) -> dict[str, Any]:
    """Delegate CyberArk PAM import directly to Commander's ``CyberArkPAMImportCommand``."""
    try:
        mod = importlib.import_module(_CYBERARK_CMD_MODULE)
        cmd_cls = getattr(mod, _CYBERARK_CMD_CLASS, None)
    except ImportError as exc:
        raise CapabilityError.from_command(
            family="pam-environment.v1",
            command="pam project cyberark-import",
            exc=exc,
            reason=f"Commander CyberArkPAMImportCommand is unavailable: {exc}",
            next_action="upgrade keepercommander to 18.1.0+ for native `pam project cyberark-import`",
        ) from exc

    if cmd_cls is None:
        raise CapabilityError.from_command(
            family="pam-environment.v1",
            command="pam project cyberark-import",
            reason="Commander CyberArkPAMImportCommand class not found",
            next_action="upgrade keepercommander to 18.1.0+ for native `pam project cyberark-import`",
        )

    cmd = cmd_cls()
    result = cmd.execute(params, **kwargs)
    return {
        "delegated_to": f"{_CYBERARK_CMD_MODULE}.{_CYBERARK_CMD_CLASS}",
        "supported": supports_pam_project_cyberark_import(),
        "server": kwargs.get("server"),
        "config": kwargs.get("config"),
        "gateway": kwargs.get("gateway"),
        "folder_mode": kwargs.get("folder_mode", "single"),
        "dry_run": bool(kwargs.get("dry_run", False)),
        "result": result,
    }


def build_cyberark_pam_manifest_stub(
    *,
    name: str,
    server: str,
    config_uid: str | None = None,
    gateway_uid: str | None = None,
    shared_folder_uid: str | None = None,
) -> dict[str, Any]:
    """Emit a companion ``pam-environment.v1`` manifest referencing the CyberArk import target."""
    pam_cfg: dict[str, Any] = {
        "uid_ref": f"pam.cfg.{name}",
        "title": f"CyberArk Imported PAM Configuration ({server})",
        "environment": "local",
    }
    if config_uid:
        pam_cfg["keeper_uid"] = config_uid
    if gateway_uid:
        pam_cfg["gateway_uid_ref"] = gateway_uid
    if shared_folder_uid:
        pam_cfg["shared_folder_uid_ref"] = shared_folder_uid
    return {
        "schema": "pam-environment.v1",
        "name": name,
        "pam_configurations": [pam_cfg],
    }


@click.command("from-cyberark")
@click.option(
    "--server",
    required=True,
    help="CyberArk PVWA hostname or URL (delegated to `pam project cyberark-import`).",
)
@click.option("--username", "-u", default=None, help="CyberArk PVWA username.")
@click.option(
    "--password-env",
    default="CYBERARK_PASSWORD",
    show_default=True,
    help="Environment variable containing CyberArk password.",
)
@click.option(
    "--api-key-env",
    default="CYBERARK_API_KEY",
    show_default=True,
    help="Environment variable containing CyberArk API key.",
)
@click.option(
    "--auth-method",
    type=click.Choice(["cyberark", "ldap", "radius", "api_key"]),
    default=None,
)
@click.option("--config", "config_uid", default=None, help="Existing PAM Configuration UID.")
@click.option("--gateway", "gateway_uid", default=None, help="PAM Gateway UID or name.")
@click.option(
    "--folder-mode",
    type=click.Choice(["single", "per_safe", "per_platform", "none"]),
    default="single",
    show_default=True,
)
@click.option("--shared-folder", default=None, help="Target Shared Folder UID or name.")
@click.option("--safe-filter", default=None, help="Wildcard filter for CyberArk Safes.")
@click.option("--platform-filter", default=None, help="Wildcard filter for CyberArk Platforms.")
@click.option("--resources-only", is_flag=True, default=False)
@click.option("--users-only", is_flag=True, default=False)
@click.option("--skip-machines", is_flag=True, default=False)
@click.option("--skip-databases", is_flag=True, default=False)
@click.option("--skip-directories", is_flag=True, default=False)
@click.option("--include-disabled", is_flag=True, default=False)
@click.option(
    "--dry-run", is_flag=True, default=False, help="Preview CyberArk import without writing."
)
@click.option(
    "--execute-live",
    is_flag=True,
    default=False,
    help="Execute `pam project cyberark-import` immediately via active Commander session.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional path to write companion pam-environment.v1 YAML.",
)
@click.option("--json", "emit_json", is_flag=True, default=False)
def from_cyberark_cmd(
    server: str,
    username: str | None,
    password_env: str,
    api_key_env: str,
    auth_method: str | None,
    config_uid: str | None,
    gateway_uid: str | None,
    folder_mode: str,
    shared_folder: str | None,
    safe_filter: str | None,
    platform_filter: str | None,
    resources_only: bool,
    users_only: bool,
    skip_machines: bool,
    skip_databases: bool,
    skip_directories: bool,
    include_disabled: bool,
    dry_run: bool,
    execute_live: bool,
    output_path: Path | None,
    emit_json: bool,
) -> None:
    """Delegate CyberArk PAM import to Commander's native ``pam project cyberark-import`` (MM-18)."""
    password = os.environ.get(password_env)
    api_key = os.environ.get(api_key_env)
    kwargs = build_cyberark_import_kwargs(
        server=server,
        username=username,
        password=password,
        api_key=api_key,
        auth_method=auth_method,
        config=config_uid,
        gateway=gateway_uid,
        folder_mode=folder_mode,
        shared_folder=shared_folder,
        safe_filter=safe_filter,
        platform_filter=platform_filter,
        resources_only=resources_only,
        users_only=users_only,
        skip_machines=skip_machines,
        skip_databases=skip_databases,
        skip_directories=skip_directories,
        include_disabled=include_disabled,
        dry_run=dry_run,
    )
    stub = build_cyberark_pam_manifest_stub(
        name="cyberark-pam-import",
        server=server,
        config_uid=config_uid,
        gateway_uid=gateway_uid,
        shared_folder_uid=shared_folder,
    )
    if output_path is not None:
        write_private_text(output_path, yaml.safe_dump(stub, sort_keys=False))

    delegated_summary: dict[str, Any] = {
        "delegated_command": "pam project cyberark-import",
        "commander_supported": supports_pam_project_cyberark_import(),
        "server": server,
        "folder_mode": folder_mode,
        "dry_run": dry_run,
        "manifest_stub": stub,
    }
    if execute_live:
        from keeper_manifest.providers.commander_cli import CommanderCliProvider  # noqa: PLC0415

        provider = CommanderCliProvider()
        params = provider._get_keeper_params()
        delegated_summary["execution"] = delegate_cyberark_pam_import(params, **kwargs)

    if emit_json:
        click.echo(json.dumps(delegated_summary, indent=2, default=str))
        return

    click.echo(
        f"Delegated CyberArk PAM import for {server} to Commander `pam project cyberark-import` "
        f"(supported={delegated_summary['commander_supported']}, dry_run={dry_run})."
    )


__all__ = [
    "build_cyberark_import_kwargs",
    "build_cyberark_pam_manifest_stub",
    "delegate_cyberark_pam_import",
    "from_cyberark_cmd",
]
