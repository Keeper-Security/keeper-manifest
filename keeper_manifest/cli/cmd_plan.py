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
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
@click.option("--auto-approve", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Show what would be adopted without writing markers")
@click.pass_context
def import_(
    ctx: click.Context,
    manifest_path: Path,
    auto_approve: bool,
    dry_run: bool,
) -> None:
    """Adopt unmanaged live records matching the manifest (writes ownership markers).

    Shows the adoption plan first, then writes markers only after confirmation.
    """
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
