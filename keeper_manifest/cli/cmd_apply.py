"""Apply CLI command for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
from typing import Any

from keeper_manifest.cli._provider_warnings import warn_if_mock_provider_skips_discovery
from keeper_manifest.cli.apply_envelope import parse_context_overrides
from keeper_manifest.cli.main import *  # noqa: F403
from keeper_manifest.core.models_apply_envelope import ApplyEnvelopeManifestV1

cli_main = importlib.import_module("keeper_manifest.cli.main")
_enforce_plaintext_credentials_allowed = cli_main._enforce_plaintext_credentials_allowed
_resolve_credential_refs_to_tmpfile = cli_main._resolve_credential_refs_to_tmpfile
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
@click.pass_context
def apply(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    allow_delete: bool,
    auto_approve: bool,
    dry_run: bool,
    allow_plaintext_credentials: bool,
    provider_override: str | None,
    state_from: Path | None,
    context_overrides: tuple[str, ...],
    ack_sealed: bool,
) -> None:
    """Apply a manifest via the selected provider."""
    ctx.ensure_object(dict)
    ctx.obj["_apply_envelope_context_overrides"] = parse_context_overrides(context_overrides)
    try:
        manifest_path, manifest_workdir, _merged_temp = _prepare_manifest_source(
            ctx,
            manifest_path,
            include_paths,
            materialize=bool(include_paths),
        )
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)
    # ── apply-envelope short-circuit before standard apply ───────────────────
    from keeper_manifest.core.manifest import load_declarative_manifest as _ldm

    try:
        _typed_early = _ldm(manifest_path)
    except Exception:
        _typed_early = None
    if isinstance(_typed_early, ApplyEnvelopeManifestV1):
        _apply_opts = cli_main.ApplyOptions(
            allow_delete=allow_delete,
            auto_approve=auto_approve,
            dry_run=dry_run,
            allow_plaintext_credentials=allow_plaintext_credentials,
            ack_sealed=ack_sealed,
            folder_uid=ctx.obj.get("folder_uid"),
            confirm=None,
            context_overrides=ctx.obj.get("_apply_envelope_context_overrides"),
        )
        cli_main._apply_envelope_manifest(
            ctx,
            manifest_path,
            envelope=_typed_early,
            options=_apply_opts,
            state_from=state_from,
        )
        sys.exit(EXIT_OK)
    # ─────────────────────────────────────────────────────────────────────────
    try:
        is_sealed = _enforce_plaintext_credentials_allowed(
            manifest_path,
            allow_plaintext_credentials=allow_plaintext_credentials,
        )
    except CapabilityError as exc:
        _echo_capability_error("security error", exc)
        sys.exit(EXIT_CAPABILITY)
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
    # Warn when mock provider is in use — changes are NOT persisted to Keeper.
    if ctx.obj.get("provider", "commander") == "mock" and not dry_run:
        click.echo(
            "\n\u26a0  WARNING: Using --provider mock. Changes are NOT persisted to Keeper.\n"
            "          To apply for real:\n"
            "            keeper-manifest apply --provider commander <manifest>\n",
            err=True,
        )
    if ctx.obj.get("provider", "commander") == "mock" and dry_run:
        warn_if_mock_provider_skips_discovery(ctx.obj.get("provider", "mock"))
    # Preserve the original directory before credential/include resolution rewrites the path.
    # Temp files may land in the OS temp dir; workdir-dependent providers need the source dir.
    manifest_path = _resolve_credential_refs_to_tmpfile(manifest_path)

    # ── keeper-manifest-spec.v1 — short-circuit before standard plan/apply ─
    from keeper_manifest.core.manifest import load_declarative_manifest as _ldm
    from keeper_manifest.core.models_keeper_manifest_spec import (
        KeeperManifestSpecManifestV1 as _SpecManifest,
    )

    try:
        _typed_early = _ldm(manifest_path)
    except Exception:
        _typed_early = None
    if isinstance(_typed_early, _SpecManifest):
        from keeper_manifest.providers.keeper_manifest_spec_provider import (
            spec_provider_for_cli as _spec_provider_for_cli,
        )

        _pname = ctx.obj.get("provider", "mock")
        try:
            _sp = _spec_provider_for_cli(
                provider_name=_pname,
                manifest_name=_typed_early.name,
                folder_uid=ctx.obj.get("folder_uid"),
            )
        except CapabilityError as _exc:
            _echo_capability_error("capability error", _exc)
            sys.exit(EXIT_CAPABILITY)
        try:
            _spec_outcomes = _sp.apply(_typed_early, dry_run=dry_run)
        except CapabilityError as _exc:
            _echo_capability_error("provider error", _exc)
            sys.exit(EXIT_CAPABILITY)
        click.echo(ctx.obj["renderer"].render_outcomes(_spec_outcomes))
        sys.exit(EXIT_OK)
    # ─────────────────────────────────────────────────────────────────────────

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
                    TerraformProvider(workdir=manifest_workdir).apply_plan(plan_obj, dry_run=True)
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
    from keeper_manifest.core.uid_continuity import (
        apply_uid_continuity,
        format_uid_continuity_human,
    )

    continuity = apply_uid_continuity(plan_obj, outcomes)
    continuity_text = format_uid_continuity_human(continuity)
    if continuity_text:
        click.echo(continuity_text, err=True)
    sys.exit(EXIT_OK)
