"""Plan, diff, and import CLI commands for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
from typing import Any

from keeper_manifest.cli.apply_envelope import parse_context_overrides
from keeper_manifest.cli.main import *  # noqa: F403

cli_main = importlib.import_module("keeper_manifest.cli.main")
_ENTERPRISE_IMPORT_UNSUPPORTED_REASON = cli_main._ENTERPRISE_IMPORT_UNSUPPORTED_REASON
_MSP_COMMANDER_UNSUPPORTED_REASON = cli_main._MSP_COMMANDER_UNSUPPORTED_REASON
_warn_credential_leakage = cli_main._warn_credential_leakage
_prepare_manifest_source = cli_main._prepare_manifest_source


def _dispatch_plan(*args: Any, **kwargs: Any) -> Any:
    return cli_main._dispatch_plan(*args, **kwargs)


def _dispatch_diff(*args: Any, **kwargs: Any) -> Any:
    return cli_main._dispatch_diff(*args, **kwargs)


def _load_plan_context(*args: Any, **kwargs: Any) -> Any:
    return cli_main._load_plan_context(*args, **kwargs)


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    return cli_main._make_provider(*args, **kwargs)


# ---------------------------------------------------------------------------
# plan / diff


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
) -> None:
    """Compute an execution plan against the configured provider.

    Exits 0 when the plan is clean, 2 when changes are present, 4 when conflicts exist.
    """
    ctx.ensure_object(dict)
    try:
        manifest_path, _manifest_workdir, _temp_path = _prepare_manifest_source(
            ctx,
            manifest_path,
            include_paths,
        )
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)
    ctx.obj["_apply_envelope_context_overrides"] = parse_context_overrides(context_overrides)
    for warning_path in include_paths or (manifest_path,):
        _warn_credential_leakage(warning_path, quiet=bool(as_json or output_format))
    ctx.obj["_explain_plan"] = explain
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
@click.pass_context
def diff(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    context_overrides: tuple[str, ...],
    state_from: Path | None,
) -> None:
    """Show a full field-level diff (secrets redacted)."""
    ctx.ensure_object(dict)
    ctx.obj["_apply_envelope_context_overrides"] = parse_context_overrides(context_overrides)
    _dispatch_diff(ctx, manifest_path, allow_delete, state_from)


@click.command(name="import")
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option("--auto-approve", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Show what would be adopted without writing markers")
@click.option(
    "--from-cyberark",
    is_flag=True,
    default=False,
    help="Hydrate PAM resources via Commander 18.1.9 `pam project cyberark-import` (KC-1246/MM-18) or CyberArk export JSON.",
)
@click.option(
    "--cyberark-json",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="CyberArk PVWA accounts JSON export to convert into pam-environment.v1 YAML.",
)
@click.option(
    "--pvwa-host", default=None, help="CyberArk PVWA server hostname for live Commander import."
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
) -> None:
    """Adopt unmanaged live records matching the manifest (writes ownership markers).

    Shows the adoption plan first, then writes markers only after confirmation.
    Pass ``--from-cyberark``, ``--from-aws``, ``--from-azure``, or ``--from-gcp``
    to delegate cloud/PAM secret hydration to Commander 18.1.9 native importers.
    """
    if from_aws or from_azure or from_gcp:
        folder_uid = (ctx.obj.get("folder_uid") if ctx.obj else None) or "SHARED_FOLDER_UID"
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
        click.echo(
            json.dumps(
                {
                    "delegated_command": delegated_cmd,
                    "command_class": command_class,
                    "kwargs": cloud_kwargs,
                },
                indent=2,
            )
        )
        sys.exit(EXIT_OK)

    if from_cyberark or cyberark_json is not None or pvwa_host is not None:
        import yaml  # noqa: PLC0415

        from keeper_manifest.migrate.from_cyberark import (  # noqa: PLC0415
            build_cyberark_import_kwargs,
            build_cyberark_pam_manifest_stub,
        )

        if cyberark_json is not None:
            raw_data = json.loads(cyberark_json.read_text(encoding="utf-8"))
            server_name = "cyberark.internal"
            if isinstance(raw_data, list) and raw_data and isinstance(raw_data[0], dict):
                server_name = str(raw_data[0].get("address") or server_name)
            elif isinstance(raw_data, dict):
                server_name = str(raw_data.get("server") or server_name)
            pam_doc = build_cyberark_pam_manifest_stub(
                name=cyberark_json.stem,
                server=pvwa_host or server_name,
                shared_folder_uid=ctx.obj.get("folder_uid") if ctx.obj else None,
            )
            rendered = yaml.safe_dump(pam_doc, sort_keys=False)
            if output_path is not None:
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(rendered, encoding="utf-8")
                click.echo(f"wrote CyberArk PAM manifest to {output_path}")
            else:
                click.echo(rendered, nl=False)
            sys.exit(EXIT_OK)

        if pvwa_host is not None:
            kwargs = build_cyberark_import_kwargs(
                server=pvwa_host,
                username=cyberark_username or "admin",
                shared_folder=ctx.obj.get("folder_uid") if ctx.obj else None,
                dry_run=dry_run or not auto_approve,
            )
            click.echo(
                json.dumps(
                    {
                        "delegated_command": "pam project cyberark-import",
                        "kwargs": kwargs,
                    },
                    indent=2,
                )
            )
            sys.exit(EXIT_OK)

        raise click.UsageError(
            "--from-cyberark requires either --cyberark-json <file> or --pvwa-host <host>"
        )

    if manifest_path is None:
        raise click.UsageError("Missing argument 'MANIFEST_PATH' (or pass --from-cyberark).")
    try:
        document = read_manifest_document(manifest_path)
        fam = validate_manifest(document)
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except UnsupportedFamilyError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)
    if fam != PAM_FAMILY:
        if fam == ENTERPRISE_FAMILY:
            if ctx.obj.get("provider") != "mock":
                click.echo(f"provider error: {_ENTERPRISE_IMPORT_UNSUPPORTED_REASON}", err=True)
                sys.exit(EXIT_CAPABILITY)
            try:
                enterprise_manifest = load_enterprise_manifest(document)
                build_enterprise_graph(enterprise_manifest)
                order = enterprise_apply_order(enterprise_manifest)
            except SchemaError as exc:
                click.echo(f"validation failed: {exc}", err=True)
                sys.exit(EXIT_SCHEMA)
            except RefError as exc:
                click.echo(f"reference error: {exc}", err=True)
                sys.exit(EXIT_REF)

            provider = _make_provider(ctx, manifest_path, enterprise=enterprise_manifest)
            try:
                live_enterprise = provider.discover_enterprise()
            except CapabilityError as exc:
                click.echo(f"discovery failed: {redact(str(exc))}", err=True)
                sys.exit(EXIT_CAPABILITY)

            changes = compute_enterprise_diff(
                enterprise_manifest,
                live_enterprise,
                manifest_name=manifest_path.stem,
                adopt=True,
            )
            import_changes = [
                change
                for change in changes
                if (change.kind is ChangeKind.UPDATE and "adoption" in (change.reason or ""))
                or change.kind is ChangeKind.CONFLICT
            ]
            plan_obj = core_build_plan(manifest_path.stem, import_changes, order)

            click.echo(ctx.obj["renderer"].render_plan(plan_obj))
            for change in plan_obj.updates:
                if change.reason:
                    click.echo(f"adoption: {change.uid_ref or change.title}: {change.reason}")
            if plan_obj.conflicts:
                for conflict in plan_obj.conflicts:
                    click.echo(
                        f"conflict: {conflict.uid_ref or conflict.title}: "
                        f"{conflict.reason or 'blocked'}",
                        err=True,
                    )
                sys.exit(EXIT_CONFLICT)
            if plan_obj.is_clean:
                click.echo("no records to adopt.")
                sys.exit(EXIT_OK)
            if dry_run:
                sys.exit(EXIT_OK)
            if not auto_approve:
                click.confirm("Proceed?", abort=True)

            try:
                outcomes = provider.adopt_enterprise_plan(plan_obj)
            except CapabilityError as exc:
                click.echo(f"provider error: {redact(str(exc))}", err=True)
                sys.exit(EXIT_CAPABILITY)

            click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
            sys.exit(EXIT_OK)
        if fam == MSP_FAMILY:
            if ctx.obj.get("provider") == "commander":
                click.echo(f"provider error: {_MSP_COMMANDER_UNSUPPORTED_REASON}", err=True)
                sys.exit(EXIT_CAPABILITY)
            bundle = _load_plan_context(ctx, manifest_path)
            msp_manifest = bundle.msp
            assert msp_manifest is not None
            changes = compute_msp_diff(msp_manifest, bundle.live_msp, adopt=True)
            adopt_changes = [
                change
                for change in changes
                if change.kind is ChangeKind.UPDATE and "adoption" in (change.reason or "")
            ]
            plan_obj = core_build_plan(bundle.manifest_name, adopt_changes, bundle.order)

            click.echo(ctx.obj["renderer"].render_plan(plan_obj))
            if plan_obj.is_clean:
                click.echo("no records to adopt.")
                sys.exit(EXIT_OK)
            if dry_run:
                sys.exit(EXIT_OK)
            if not auto_approve:
                click.confirm("Proceed?", abort=True)

            try:
                outcomes = bundle.provider.adopt_managed_companies(plan_obj)
            except CapabilityError as exc:
                click.echo(f"provider error: {redact(str(exc))}", err=True)
                sys.exit(EXIT_CAPABILITY)

            click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
            sys.exit(EXIT_OK)
        click.echo(
            "capability error: keeper-manifest import applies to pam-environment.v1 only.", err=True
        )
        sys.exit(EXIT_CAPABILITY)

    bundle = _load_plan_context(ctx, manifest_path)
    pam_manifest = bundle.pam
    assert pam_manifest is not None
    order, live = bundle.order, bundle.live
    try:
        changes = compute_diff(pam_manifest, live, adopt=True)
    except OwnershipError as exc:
        click.echo(f"ownership error: {exc}", err=True)
        sys.exit(EXIT_CAPABILITY)

    adopt_changes = [
        change
        for change in changes
        if change.kind is ChangeKind.UPDATE and "adoption" in (change.reason or "")
    ]
    plan_obj = core_build_plan(pam_manifest.name, adopt_changes, order)

    click.echo(ctx.obj["renderer"].render_plan(plan_obj))
    if plan_obj.is_clean:
        click.echo("no records to adopt.")
        sys.exit(EXIT_OK)
    if dry_run:
        sys.exit(EXIT_OK)
    if not auto_approve:
        click.confirm("Proceed?", abort=True)

    provider = bundle.provider
    try:
        outcomes = provider.apply_plan(plan_obj, dry_run=False)
    except CapabilityError as exc:
        click.echo(f"provider error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)

    click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
    sys.exit(EXIT_OK)
