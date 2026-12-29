"""Plan, diff, and import CLI commands for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli.apply_envelope import parse_context_overrides
from keeper_manifest.cli.main import *  # noqa: F403
from keeper_manifest.cli.main import EXIT_GENERIC, EXIT_OK, EXIT_SCHEMA
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.errors import CapabilityError, ManifestError, SchemaError

cli_main = importlib.import_module("keeper_manifest.cli.main")
_warn_credential_leakage = cli_main._warn_credential_leakage
_prepare_manifest_source = cli_main._prepare_manifest_source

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


def _dispatch_plan(*args: Any, **kwargs: Any) -> Any:
    return cli_main._dispatch_plan(*args, **kwargs)


def _dispatch_diff(*args: Any, **kwargs: Any) -> Any:
    return cli_main._dispatch_diff(*args, **kwargs)


def _load_plan_context(*args: Any, **kwargs: Any) -> Any:
    return cli_main._load_plan_context(*args, **kwargs)


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    return cli_main._make_provider(*args, **kwargs)


def _execute_native_import(ctx: click.Context, command_class: str, kwargs: dict[str, Any]) -> None:
    """Invoke native Commander only after the caller's explicit live approval."""
    if command_class.endswith("CyberArkPAMImportCommand"):
        raise click.UsageError(
            "native CyberArk cannot honor --folder-uid Vault scope; use exported account conversion or migrate from-cyberark --config with an existing PAM configuration"
        )
    if (ctx.obj or {}).get("provider", "mock") != "commander":
        raise click.UsageError("native import execution requires --provider commander")
    if not ((ctx.obj or {}).get("folder_uid") or os.environ.get("KEEPER_DECLARATIVE_FOLDER")):
        raise click.UsageError("native import execution requires --folder-uid")
    from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
    from keeper_manifest.migrate.from_cyberark import protected_native_execution
    from keeper_manifest.providers._commander_mixins._shared import (
        _ensure_vault_session_synced,
        _is_live_commander_params,
    )

    known_secrets = extract_structured_secrets(kwargs)
    try:
        with protected_native_execution():
            provider = _make_provider(ctx, Path("native-import.yaml"))
            params = provider._get_keeper_params()
            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)
            module, _, name = command_class.rpartition(".")
            getattr(importlib.import_module(module), name)().execute(params, **kwargs)
    except CapabilityError as exc:
        clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
        raise click.ClickException(clean_msg) from None


# ---------------------------------------------------------------------------
# plan / diff


def _compute_plan_source_digest(paths: tuple[Path, ...]) -> str:
    """Compute the raw source SHA-256 matching ``cli._apply.flow._capture_apply_source``."""
    inputs: list[dict[str, str]] = []
    for path in paths:
        canonical = path.expanduser().resolve()
        with km_fs.WorkspaceRoot(canonical.parent, label="manifest") as root:
            raw = km_fs.read_bytes(root, canonical.name, label="manifest")
        inputs.append(
            {
                "path": str(canonical),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    if len(inputs) == 1:
        return inputs[0]["sha256"]
    return hashlib.sha256(
        json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@click.command()
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--include",
    "include_paths",
    multiple=True,
    type=click.Path(exists=True, path_type=Path),
    help="Include and deep-merge an additional manifest file. May be used more than once.",
)
@click.option("--allow-delete", is_flag=True)
@click.option("--explain", is_flag=True, help="Explain why each plan row is proposed.")
@click.option("--json", "as_json", is_flag=True, help="Emit plan as JSON")
@click.option(
    "--format",
    "output_format",
    metavar="FORMAT",
    default=None,
    help="Emit plan as table, json, atlantis, or github-comment.",
)
@click.option(
    "--provider",
    "provider_override",
    type=click.Choice(["mock", "commander", "service"]),
    default=None,
    help="Override the configured provider",
)
@click.option(
    "--state-from",
    "state_from",
    type=click.Path(path_type=Path),
    default=None,
    help=(
        "Seed the mock provider's in-memory state from this manifest before running "
        "the command. Mock provider only."
    ),
)
@click.option(
    "--context",
    "context_overrides",
    multiple=True,
    help=(
        "Context override for apply-envelope manifests. "
        "Format: --context msp=/path/to/config.json or --context vault=ksm:<record-uid>."
    ),
)
@click.option(
    "--notify-webhook",
    "notify_webhook",
    default=None,
    metavar="URL",
    help=(
        "POST the plan JSON to URL when non-NOOP changes are detected. "
        "Only http:// and https:// schemes are accepted (SSRF guard). "
        "Connection errors log a warning to stderr but do not fail the command."
    ),
)
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    default=False,
    help="Suppress side-effects (e.g. webhook POST). Exit codes are unchanged.",
)
@click.option(
    "--allow-terraform-execution",
    is_flag=True,
    help=(
        "Allow Terraform to execute workspace providers/configuration during planning. "
        "Use only for trusted workspaces."
    ),
)
@click.option(
    "--out",
    "plan_out",
    type=click.Path(path_type=Path),
    default=None,
    help=(
        "Write a PreparedPlan JSON artifact (0600) and emit its external SHA-256 digest "
        "for apply --plan --expected-plan-sha256."
    ),
)
@click.option(
    "--folder-uid",
    "folder_uid_override",
    default=None,
    help="Keeper folder UID scope (for commander provider)",
)
@click.pass_context
def plan(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    allow_delete: bool,
    explain: bool,
    as_json: bool,
    output_format: str | None,
    provider_override: str | None,
    state_from: Path | None,
    context_overrides: tuple[str, ...],
    notify_webhook: str | None,
    dry_run: bool,
    allow_terraform_execution: bool,
    plan_out: Path | None,
    folder_uid_override: str | None = None,
) -> None:
    """Compute an execution plan against the configured provider.

    Exits 0 when the plan is clean, 2 when changes are present, 4 when conflicts exist.
    """
    ctx.ensure_object(dict)
    effective_provider = provider_override or str(ctx.obj.get("provider", "mock"))
    _validate_commander_folder_uid(
        ctx,
        folder_uid_override=folder_uid_override,
        provider_name=effective_provider,
    )
    if folder_uid_override is not None:
        ctx.obj["folder_uid"] = folder_uid_override
    source_paths = (
        tuple(include_paths) if include_paths else ((manifest_path,) if manifest_path else ())
    )
    try:
        manifest_path, _manifest_workdir, _temp_path = _prepare_manifest_source(
            ctx,
            manifest_path,
            include_paths,
        )
    except SchemaError as exc:
        if as_json or (output_format and output_format.lower() == "json"):
            km_output.emit_json(
                {
                    "ok": False,
                    "valid": False,
                    "error_kind": "schema_error",
                    "error": str(exc),
                    "exit_code": EXIT_SCHEMA,
                },
                indent=2,
            )
        else:
            km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        km_output.emit_err(f"manifest error: {exc}")
        sys.exit(EXIT_GENERIC)
    ctx.obj["_apply_envelope_context_overrides"] = parse_context_overrides(context_overrides)
    ctx.obj["_allow_terraform_execution"] = allow_terraform_execution
    if plan_out is not None:
        digest_paths = source_paths or (manifest_path,)
        try:
            ctx.obj["_plan_source_digest"] = _compute_plan_source_digest(digest_paths)
        except (OSError, ValueError) as exc:
            km_output.emit_err(f"manifest error: {exc}")
            sys.exit(EXIT_GENERIC)
        ctx.obj["_plan_out_path"] = plan_out
    else:
        ctx.obj.pop("_plan_source_digest", None)
        ctx.obj.pop("_plan_out_path", None)
    for warning_path in include_paths or (manifest_path,):
        _warn_credential_leakage(warning_path, quiet=bool(as_json or output_format))
    ctx.obj["_explain_plan"] = explain
    ctx.obj["_plan_json_output"] = bool(
        as_json or (output_format and output_format.lower() == "json")
    )
    _dispatch_plan(
        ctx,
        manifest_path,
        allow_delete,
        as_json,
        output_format,
        provider_override,
        state_from,
        notify_webhook,
        dry_run,
    )


@click.command()
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
@click.option("--allow-delete", is_flag=True)
@click.option(
    "--context",
    "context_overrides",
    multiple=True,
    help=(
        "Context override for apply-envelope manifests. "
        "Format: --context msp=/path/to/config.json or --context vault=ksm:<record-uid>."
    ),
)
@click.option(
    "--state-from",
    "state_from",
    type=click.Path(path_type=Path),
    default=None,
    help=(
        "Seed the mock provider's in-memory state from this manifest before running "
        "the command. Mock provider only."
    ),
)
@click.option(
    "--allow-terraform-execution",
    is_flag=True,
    help=(
        "Allow Terraform to execute workspace providers/configuration during planning. "
        "Use only for trusted workspaces."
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
def diff(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    context_overrides: tuple[str, ...],
    state_from: Path | None,
    allow_terraform_execution: bool,
    provider_override: str | None = None,
    folder_uid_override: str | None = None,
) -> None:
    """Show a full field-level diff (secrets redacted)."""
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
    ctx.obj["_apply_envelope_context_overrides"] = parse_context_overrides(context_overrides)
    ctx.obj["_allow_terraform_execution"] = allow_terraform_execution
    _dispatch_diff(ctx, manifest_path, allow_delete, state_from)


@click.command(name="import")
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option("--auto-approve", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Show what would be adopted without writing markers")
@click.option(
    "--from-cyberark",
    is_flag=True,
    default=False,
    help="Convert exported CyberArk accounts or preview native PAM-import options.",
)
@click.option(
    "--cyberark-json",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="CyberArk PVWA accounts JSON export to convert into pam-environment.v1 YAML.",
)
@click.option(
    "--pvwa-host",
    default=None,
    help="CyberArk PVWA hostname for preview; scoped live execution uses migrate from-cyberark --config.",
)
@click.option("--cyberark-username", default=None, help="CyberArk PVWA username.")
@click.option(
    "--from-aws",
    is_flag=True,
    default=False,
    help="Delegate AWS Secrets Manager import to Commander 18.1.9 `aws-secrets-import` (AwsSecretsImportCommand).",
)
@click.option(
    "--from-azure",
    is_flag=True,
    default=False,
    help="Delegate Azure Key Vault import to Commander 18.1.9 `azure-secrets-import` (AzureSecretsImportCommand).",
)
@click.option(
    "--from-gcp",
    is_flag=True,
    default=False,
    help="Delegate GCP Secret Manager import to Commander 18.1.9 `gcp-secrets-import` (GcpSecretsImportCommand).",
)
@click.option("--cloud-region", default=None, help="AWS region for --from-aws (e.g. us-east-1).")
@click.option("--azure-vault", default=None, help="Azure Key Vault name for --from-azure.")
@click.option("--gcp-project", default=None, help="GCP project ID for --from-gcp.")
@click.option(
    "--filter-prefix", default=None, help="Optional secret name prefix filter (--name-starts-with)."
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Output manifest YAML path when using --from-cyberark.",
)
@click.option(
    "--allow-plaintext-output",
    is_flag=True,
    help="Allow value-bearing CyberArk export artifacts or stdout.",
)
@click.pass_context
def import_(
    ctx: click.Context,
    manifest_path: Path | None,
    auto_approve: bool,
    dry_run: bool,
    from_cyberark: bool = False,
    cyberark_json: Path | None = None,
    pvwa_host: str | None = None,
    cyberark_username: str | None = None,
    from_aws: bool = False,
    from_azure: bool = False,
    from_gcp: bool = False,
    cloud_region: str | None = None,
    azure_vault: str | None = None,
    gcp_project: str | None = None,
    filter_prefix: str | None = None,
    output_path: Path | None = None,
    allow_plaintext_output: bool = False,
) -> None:
    """Adopt unmanaged live records matching the manifest (writes ownership markers).

    Shows the adoption plan first, then writes markers only after confirmation.
    Pass ``--from-cyberark``, ``--from-aws``, ``--from-azure``, or ``--from-gcp``
    to delegate cloud/PAM secret hydration to Commander 18.1.9 native importers.
    """
    if (
        sum(
            bool(v)
            for v in (
                from_aws,
                from_azure,
                from_gcp,
                from_cyberark or cyberark_json is not None or pvwa_host is not None,
            )
        )
        > 1
    ):
        raise click.UsageError("select exactly one import source")
    if cyberark_json is not None and pvwa_host is not None:
        raise click.UsageError("select CyberArk export JSON or live server, not both")
    if from_aws or from_azure or from_gcp:
        folder_uid = (ctx.obj.get("folder_uid") if ctx.obj else None) or os.environ.get(
            "KEEPER_DECLARATIVE_FOLDER"
        )
        cloud_kwargs: dict[str, Any] = {
            "folder": folder_uid,
            "dry_run": dry_run or not auto_approve,
        }
        if filter_prefix:
            cloud_kwargs["filter_name_starts_with"] = filter_prefix
        if from_aws:
            delegated_cmd = "aws-secrets-import"
            command_class = "keepercommander.commands.aws_import.AwsSecretsImportCommand"
            if cloud_region:
                cloud_kwargs["region"] = cloud_region
        elif from_azure:
            if not azure_vault:
                raise click.UsageError("--from-azure requires --azure-vault <vault-name>")
            delegated_cmd = "azure-secrets-import"
            command_class = "keepercommander.commands.azure_import.AzureSecretsImportCommand"
            cloud_kwargs["vault_name"] = azure_vault
        else:
            if not gcp_project:
                raise click.UsageError("--from-gcp requires --gcp-project <project-id>")
            delegated_cmd = "gcp-secrets-import"
            command_class = "keepercommander.commands.gcp_import.GcpSecretsImportCommand"
            cloud_kwargs["project_id"] = gcp_project
        execute = auto_approve and not dry_run
        if execute:
            _execute_native_import(ctx, command_class, cloud_kwargs)
        km_output.emit_json(
            {
                "executed": execute,
                "mode": "native_execution" if execute else "metadata_only_preview",
                "delegated_command": delegated_cmd,
                "command_class": command_class,
                "kwargs": cloud_kwargs,
            },
            indent=2,
        )
        sys.exit(EXIT_OK)

    if from_cyberark or cyberark_json is not None or pvwa_host is not None:
        import yaml  # noqa: PLC0415

        from keeper_manifest.migrate.from_cyberark import (  # noqa: PLC0415
            build_cyberark_import_kwargs,
            convert_cyberark_export,
        )

        if cyberark_json is not None:
            from keeper_manifest.core.resource_limits import (  # noqa: PLC0415
                json_loads_limited,
                positive_int_env,
                read_text_limited,
            )

            max_bytes = positive_int_env("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", 20 * 1024 * 1024)
            max_depth = positive_int_env("KEEPER_MANIFEST_MAX_JSON_DEPTH", 64)
            raw_text = read_text_limited(
                cyberark_json,
                max_bytes=max_bytes,
                label="CyberArk export",
                limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                encoding="utf-8",
            )
            raw_data = json_loads_limited(
                raw_text,
                max_bytes=max_bytes,
                max_depth=max_depth,
                label="CyberArk export",
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_JSON_DEPTH",
            )
            pam_doc = convert_cyberark_export(raw_data, name=cyberark_json.stem)
            if not allow_plaintext_output:
                from keeper_manifest.core.redact import is_secret_key

                def has_secret(value: Any) -> bool:
                    if isinstance(value, dict):
                        return any(
                            (is_secret_key(str(k)) and v not in (None, "", False)) or has_secret(v)
                            for k, v in value.items()
                        )
                    return isinstance(value, list) and any(has_secret(v) for v in value)

                if has_secret(raw_data):
                    raise click.UsageError(
                        "value-bearing CyberArk exports require --allow-plaintext-output"
                    )
            rendered = yaml.safe_dump(pam_doc, sort_keys=False)
            if output_path is not None:
                from keeper_manifest.migrate.output import write_private_text

                write_private_text(output_path, rendered)
                km_output.emit_terminal(f"wrote CyberArk PAM manifest to {output_path}")
            else:
                km_output.emit_terminal_raw(rendered, nl=False)
            sys.exit(EXIT_OK)

        if pvwa_host is not None:
            kwargs = build_cyberark_import_kwargs(
                server=pvwa_host,
                username=cyberark_username,
                dry_run=dry_run or not auto_approve,
            )
            execute = auto_approve and not dry_run
            if execute:
                kwargs["password"] = os.environ.get("CYBERARK_PASSWORD")
                kwargs["api_key"] = os.environ.get("CYBERARK_API_KEY")
                _execute_native_import(
                    ctx,
                    "keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand",
                    kwargs,
                )
            from keeper_manifest.core.redact import redact

            km_output.emit_json(
                {
                    "executed": execute,
                    "mode": "native_execution" if execute else "metadata_only_preview",
                    "execution_supported": False,
                    "execution_limitation": "native CyberArk cannot honor Vault folder scope; use migrate from-cyberark --config",
                    "delegated_command": "pam project cyberark-import",
                    "kwargs": redact(kwargs),
                },
                indent=2,
            )
            sys.exit(EXIT_OK)

        raise click.UsageError(
            "--from-cyberark requires either --cyberark-json <file> or --pvwa-host <host>"
        )

    if manifest_path is None:
        raise click.UsageError("Missing argument 'MANIFEST_PATH' (or pass --from-cyberark).")
    from keeper_manifest.cli.family_import import run_import  # noqa: PLC0415

    run_import(
        ctx,
        manifest_path,
        auto_approve=auto_approve,
        dry_run=dry_run,
        load_plan_context=_load_plan_context,
        dispatch_plan_changes=cli_main._dispatch_plan_changes,
    )
