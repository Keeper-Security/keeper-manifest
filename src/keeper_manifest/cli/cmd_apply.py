"""Apply CLI command for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli.apply_envelope import parse_context_overrides
from keeper_manifest.cli.main import *  # noqa: F403
from keeper_manifest.cli.main import EXIT_GENERIC, EXIT_SCHEMA
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.errors import ManifestError, SchemaError

cli_main = importlib.import_module("keeper_manifest.cli.main")
_enforce_plaintext_credentials_allowed = cli_main._enforce_plaintext_credentials_allowed
_resolve_credential_refs_in_memory = cli_main._resolve_credential_refs_in_memory
_echo_capability_error = cli_main._echo_capability_error
_prepare_manifest_source = cli_main._prepare_manifest_source


def _maybe_seed_mock_from_state_manifest(*args: Any, **kwargs: Any) -> Any:
    return cli_main._maybe_seed_mock_from_state_manifest(*args, **kwargs)


def _build_plan(*args: Any, **kwargs: Any) -> Any:
    return cli_main._build_plan(*args, **kwargs)


def _dispatch_apply_plan(*args: Any, **kwargs: Any) -> Any:
    return cli_main._dispatch_apply_plan(*args, **kwargs)


def _exit_from_plan(*args: Any, **kwargs: Any) -> Any:
    return cli_main._exit_from_plan(*args, **kwargs)


# ---------------------------------------------------------------------------
# apply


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
@click.option("--auto-approve", "--yes", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Render what would run without mutating")
@click.option(
    "--allow-terraform-execution",
    is_flag=True,
    help=(
        "Allow Terraform to execute workspace providers/configuration during planning/apply. "
        "Use only for trusted workspaces."
    ),
)
@click.option(
    "--allow-plaintext-credentials",
    is_flag=True,
    default=False,
    help="Allow unsealed manifests containing raw credential values.",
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
    "--ack-sealed",
    "ack_sealed",
    is_flag=True,
    default=False,
    help=(
        "Acknowledge that this manifest contains plain-text credential values "
        "(sealed: true or *-seed.yaml filename convention). Required when applying "
        "a sealed seed manifest. The file should be deleted or encrypted after apply."
    ),
)
@click.option(
    "--reconcile-journal",
    "reconcile_journal",
    is_flag=True,
    default=False,
    help=(
        "Reconcile and clear stale/unresolved operations in the local apply journal "
        "before planning and applying."
    ),
)
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Emit machine-readable apply summary and outcomes JSON to stdout.",
)
@click.option(
    "--plan",
    "plan_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="PreparedPlan JSON artifact to verify before mutation.",
)
@click.option(
    "--expected-plan-sha256",
    "expected_plan_sha256",
    default=None,
    help=(
        "External 64-hex SHA-256 approval digest for --plan "
        "(required with --plan and for live non-mock --auto-approve without a PreparedPlan)."
    ),
)
@click.option(
    "--max-deletes",
    "max_deletes",
    type=click.IntRange(min=0),
    default=None,
    help="Hard upper bound on DELETE operations permitted during apply.",
)
@click.option(
    "--allow-empty-delete",
    "allow_empty_delete",
    is_flag=True,
    default=False,
    help="Explicitly allow deleting 100% of owned resources (e.g. an empty manifest).",
)
@click.option(
    "--folder-uid",
    "folder_uid_override",
    default=None,
    help="Keeper folder UID scope (for commander provider)",
)
@click.pass_context
def apply(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    allow_delete: bool,
    auto_approve: bool,
    dry_run: bool,
    allow_terraform_execution: bool,
    allow_plaintext_credentials: bool,
    provider_override: str | None,
    state_from: Path | None,
    context_overrides: tuple[str, ...],
    ack_sealed: bool,
    reconcile_journal: bool,
    as_json: bool,
    plan_file: Path | None = None,
    expected_plan_sha256: str | None = None,
    max_deletes: int | None = None,
    allow_empty_delete: bool = False,
    folder_uid_override: str | None = None,
) -> None:
    """Apply a manifest through the shared CLI/library implementation."""
    ctx.ensure_object(dict)
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    if folder_uid_override is not None:
        ctx.obj["folder_uid"] = folder_uid_override
    ctx.obj["_allow_terraform_execution"] = allow_terraform_execution
    ctx.obj["_apply_envelope_context_overrides"] = parse_context_overrides(context_overrides)
    try:
        if dry_run:
            manifest_path, manifest_workdir, _merged_temp = _prepare_manifest_source(
                ctx, manifest_path, include_paths, materialize=bool(include_paths)
            )
        else:
            if include_paths:
                if manifest_path is not None:
                    raise click.UsageError("use either MANIFEST_PATH or --include, not both")
                ctx.obj["_manifest_include_paths"] = include_paths
                manifest_path = include_paths[0]
            if manifest_path is None:
                raise click.UsageError("missing MANIFEST_PATH or at least one --include")
            manifest_workdir = manifest_path.parent
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        km_output.emit_err(f"manifest error: {exc}")
        sys.exit(EXIT_GENERIC)
    options = cli_main.ApplyOptions(
        allow_delete=allow_delete,
        auto_approve=auto_approve,
        dry_run=dry_run,
        allow_plaintext_credentials=allow_plaintext_credentials,
        ack_sealed=ack_sealed,
        folder_uid=ctx.obj.get("folder_uid"),
        context_overrides=ctx.obj.get("_apply_envelope_context_overrides"),
        reconcile_journal=reconcile_journal,
        as_json=as_json,
        plan_file=plan_file,
        expected_plan_sha256=expected_plan_sha256,
        max_deletes=max_deletes,
        allow_empty_delete=allow_empty_delete,
    )
    from keeper_manifest.cli._apply.flow import run_apply_command_body

    try:
        run_apply_command_body(
            _ApplyRuntime(),
            ctx,
            manifest_path,
            options,
            state_from=state_from,
            manifest_workdir=manifest_workdir,
        )
    except SchemaError as exc:
        if as_json:
            km_output.emit_json(
                {
                    "ok": False,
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
        if as_json:
            km_output.emit_json(
                {
                    "ok": False,
                    "error_kind": "manifest_error",
                    "error": str(exc),
                    "exit_code": EXIT_GENERIC,
                },
                indent=2,
            )
        else:
            km_output.emit_err(f"manifest error: {exc}")
        sys.exit(EXIT_GENERIC)


class _ApplyRuntime:
    """Keep legacy command-module monkeypatch seams while sharing all behavior."""

    def __getattr__(self, name: str) -> Any:
        if name in {
            "_build_plan",
            "_dispatch_apply_plan",
            "_exit_from_plan",
            "_enforce_plaintext_credentials_allowed",
            "_resolve_credential_refs_in_memory",
            "_maybe_seed_mock_from_state_manifest",
            "_echo_capability_error",
        }:
            return globals()[name]
        return getattr(cli_main, name)
