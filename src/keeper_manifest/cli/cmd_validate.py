"""Validate CLI command for keeper-manifest."""

# ruff: noqa: F401,F403,F405
from __future__ import annotations

import importlib
import re
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli._validate_stages import (
    _ONLINE_SUPPORTED_NON_PAM_FAMILIES,
    _VALIDATE_NON_PAM_HANDLERS,
    _attach_canonical_yaml,
    _canonical_yaml_dump,
    _diff_counts_basic,
    _diff_counts_extended,
    _emit_canonical_text,
    _exit_if_online_binding_stages_failed,
    _load_validated_family,
    _pam_stage4_gateway_check,
    _PamOnlineSummary,
    _prepare_validate_manifest_path,
    _reject_unsupported_online_non_pam,
    _run_non_pam_validate,
    _run_pam_online_validation,
    _run_vault_online_validation,
    _validate_enterprise_family,
    _validate_jit_access_family,
    _validate_msp_family,
    _validate_pam_family,
    _validate_rotation_policy_family,
    _validate_schema_only_family,
    _validate_sharing_family,
    _validate_vault_family,
    _ValidateInputs,
    _VaultOnlineSummary,
)
from keeper_manifest.cli.main import *  # noqa: F403
from keeper_manifest.core.schema import PAM_FAMILY

cli_main = importlib.import_module("keeper_manifest.cli.main")
_warn_credential_leakage = cli_main._warn_credential_leakage
_prepare_manifest_source = cli_main._prepare_manifest_source
_vault_live_inputs = cli_main._vault_live_inputs
_enterprise_live_object_count = cli_main._enterprise_live_object_count
_rotation_policy_apply_order = cli_main._rotation_policy_apply_order
_rotation_policy_missing_targets = cli_main._rotation_policy_missing_targets
_jit_apply_order = cli_main._jit_apply_order

_COMMANDER_FOLDER_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_COMMANDER_ROOT_TEST_UID_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _validate_commander_folder_uid(
    ctx: click.Context,
    *,
    folder_uid_override: str | None,
    provider_name: str,
) -> None:
    if provider_name not in ("commander", "service"):
        return
    if folder_uid_override is not None and folder_uid_override != "":
        if not _COMMANDER_FOLDER_UID_RE.fullmatch(folder_uid_override):
            raise click.UsageError(
                "--folder-uid must be a canonical 22-character Keeper UID ([A-Za-z0-9_-]{22})"
            )
        return
    root_folder_uid = ctx.obj.get("folder_uid")
    if isinstance(root_folder_uid, str) and root_folder_uid != "":
        if not (
            _COMMANDER_FOLDER_UID_RE.fullmatch(root_folder_uid)
            or _COMMANDER_ROOT_TEST_UID_RE.fullmatch(root_folder_uid)
        ):
            raise click.UsageError(
                "--folder-uid must be a canonical 22-character Keeper UID ([A-Za-z0-9_-]{22})"
            )


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    return cli_main._make_provider(*args, **kwargs)


def CommanderCliProvider(*args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
    return cli_main.CommanderCliProvider(*args, **kwargs)


# ---------------------------------------------------------------------------
# validate


@click.command()
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--include",
    "include_paths",
    multiple=True,
    type=click.Path(exists=True, path_type=Path),
    help="Include and deep-merge an additional manifest file. May be used more than once.",
)
@click.option("--emit-canonical", is_flag=True, help="Print the canonicalised document")
@click.option("--json", "as_json", is_flag=True, help="Emit validation summary as JSON on stdout")
@click.option(
    "--online",
    is_flag=True,
    help=(
        "Tenant checks: PAM discover+diff; keeper-vault.v1 discover+diff; "
        "MSP discover+diff; keeper-enterprise.v1 enterprise-info discover+diff"
    ),
)
@click.option(
    "--provider",
    "provider_override",
    type=click.Choice(["mock", "commander", "service"]),
    default=None,
    help="Override the configured provider",
)
@click.option(
    "--folder-uid",
    "folder_uid_override",
    default=None,
    help="Keeper folder UID scope (for commander/service provider)",
)
@click.pass_context
def validate(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    emit_canonical: bool,
    as_json: bool,
    online: bool,
    provider_override: str | None = None,
    folder_uid_override: str | None = None,
) -> None:
    """Validate JSON Schema for any packaged family; typed graph / online checks where wired.

    \b
    Exit codes:
      0  validation passed
      1  unexpected/internal error
      2  schema or typed-model validation failed
      3  reference error
      5  capability/provider error
    """
    ctx.ensure_object(dict)
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    _validate_commander_folder_uid(
        ctx,
        folder_uid_override=folder_uid_override,
        provider_name=str(ctx.obj.get("provider", "mock")),
    )
    if folder_uid_override is not None:
        ctx.obj["folder_uid"] = folder_uid_override
    manifest_path = _prepare_validate_manifest_path(
        ctx, manifest_path, include_paths, as_json=as_json
    )

    for warning_path in include_paths or (manifest_path,):
        _warn_credential_leakage(warning_path, quiet=as_json)

    document, family = _load_validated_family(ctx, manifest_path, as_json=as_json)
    inputs = _ValidateInputs(
        ctx=ctx,
        manifest_path=manifest_path,
        document=document,
        family=family,
        emit_canonical=emit_canonical,
        as_json=as_json,
        online=online,
    )

    if family != PAM_FAMILY:
        _run_non_pam_validate(inputs)
        return

    _validate_pam_family(inputs)
