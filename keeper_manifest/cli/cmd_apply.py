"""Apply CLI command for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
from typing import Any

from keeper_manifest.cli.main import *  # noqa: F403

cli_main = importlib.import_module("keeper_manifest.cli.main")
_warn_credential_leakage = cli_main._warn_credential_leakage
_resolve_credential_refs_to_tmpfile = cli_main._resolve_credential_refs_to_tmpfile
_echo_capability_error = cli_main._echo_capability_error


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
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
@click.option("--allow-delete", is_flag=True)
@click.option("--auto-approve", "--yes", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Render what would run without mutating")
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
@click.pass_context
def apply(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    auto_approve: bool,
    dry_run: bool,
    provider_override: str | None,
    state_from: Path | None,
    ack_sealed: bool,
) -> None:
    """Apply a manifest via the selected provider."""
    is_sealed = _warn_credential_leakage(manifest_path)
    if is_sealed and not ack_sealed and not dry_run:
        click.echo(
            "\nERROR: This is a sealed manifest (contains plain-text credentials).\n"
            "Re-run with --ack-sealed to confirm you understand the security implications:\n"
            "  1. This file must NOT be committed to git.\n"
            "  2. Delete or encrypt it after apply.\n"
            "  3. All future manifests must reference these records by uid_ref only.\n",
            err=True,
        )
        sys.exit(EXIT_GENERIC)
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    _maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    # Preserve the original directory before credential resolution rewrites the path.
    # The temp file may land in the OS temp dir; workdir-dependent providers need the
    # source manifest's parent, not the temp file's parent.
    manifest_workdir = manifest_path.parent
    manifest_path = _resolve_credential_refs_to_tmpfile(manifest_path)
    plan_obj = _build_plan(ctx, manifest_path, allow_delete=allow_delete)
    bundle = ctx.obj["_plan_bundle"]
    if dry_run:
        click.echo(ctx.obj["renderer"].render_plan(plan_obj))
        if bundle.k8s_eso is not None:
            if ctx.obj.get("provider") != "mock":
                try:
                    K8sEsoProvider().apply_plan(plan_obj, dry_run=True)
                except CapabilityError as exc:
                    _echo_capability_error("provider error", exc)
                    sys.exit(EXIT_CAPABILITY)
            sys.exit(EXIT_OK)
        if bundle.terraform is not None:
            if ctx.obj.get("provider") != "mock":
                try:
                    TerraformProvider(workdir=manifest_workdir).apply_plan(
                        plan_obj, dry_run=True
                    )
                except CapabilityError as exc:
                    _echo_capability_error("provider error", exc)
                    sys.exit(EXIT_CAPABILITY)
            sys.exit(EXIT_OK)
        sys.exit(_exit_from_plan(plan_obj))
    click.echo(ctx.obj["renderer"].render_plan(plan_obj))
    if plan_obj.is_clean:
        click.echo("nothing to do.")
        sys.exit(EXIT_OK)
    if plan_obj.conflicts and not allow_delete:
        for conflict in plan_obj.conflicts:
            if conflict.reason:
                click.echo(f"conflict: {conflict.reason}", err=True)
        click.echo(f"{len(plan_obj.conflicts)} conflict(s) must be resolved first.", err=True)
        sys.exit(EXIT_CONFLICT)
    if not auto_approve and not dry_run:
        click.confirm("Proceed?", abort=True)
    provider = bundle.provider
    try:
        outcomes = _dispatch_apply_plan(
            bundle,
            provider,
            plan_obj,
            provider_name=str(ctx.obj.get("provider", "mock")),
            manifest_path=manifest_path,
            manifest_workdir=manifest_workdir,
            dry_run=dry_run,
        )
    except CapabilityError as exc:
        _echo_capability_error("provider error", exc)
        sys.exit(EXIT_CAPABILITY)
    click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
    sys.exit(EXIT_OK)
