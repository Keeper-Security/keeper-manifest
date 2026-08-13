"""Apply command flow extracted from ``cli.main``."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import click


def run_apply_command_body(
    runtime: ModuleType,
    ctx: click.Context,
    manifest_path: Path,
    options: Any,
) -> None:
    """Shared body between the apply Click command and shim entry point."""
    try:
        typed_early = runtime.load_declarative_manifest(manifest_path)
    except Exception:
        typed_early = None
    if isinstance(typed_early, runtime.ApplyEnvelopeManifestV1):
        apply_envelope_manifest(
            runtime,
            ctx,
            manifest_path,
            envelope=typed_early,
            options=options,
            state_from=None,
        )
        sys.exit(runtime.EXIT_OK)
    try:
        is_sealed = runtime._enforce_plaintext_credentials_allowed(
            manifest_path,
            allow_plaintext_credentials=options.allow_plaintext_credentials,
        )
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("security error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    if is_sealed and not options.ack_sealed and not options.dry_run:
        runtime._emit_sealed_manifest_ack_required()
        sys.exit(runtime.EXIT_GENERIC)

    try:
        typed_early = runtime.load_declarative_manifest(manifest_path)
    except Exception:
        typed_early = None
    if isinstance(typed_early, runtime.KeeperManifestSpecManifestV1):
        from keeper_manifest.providers.keeper_manifest_spec_provider import (
            spec_provider_for_cli,
        )

        provider_name = ctx.obj.get("provider", "mock")
        try:
            spec_provider = spec_provider_for_cli(
                provider_name=provider_name,
                manifest_name=typed_early.name,
                folder_uid=ctx.obj.get("folder_uid"),
            )
        except runtime.CapabilityError as exc:
            runtime._echo_capability_error("capability error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        try:
            spec_outcomes = spec_provider.apply(typed_early, dry_run=options.dry_run)
        except runtime.CapabilityError as exc:
            runtime._echo_capability_error("provider error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        click.echo(ctx.obj["renderer"].render_outcomes(spec_outcomes))
        sys.exit(runtime.EXIT_OK)

    plan_obj = runtime._build_plan(ctx, manifest_path, allow_delete=options.allow_delete)
    bundle = ctx.obj["_plan_bundle"]
    if options.dry_run:
        click.echo(ctx.obj["renderer"].render_plan(plan_obj))
        _run_delivery_dry_run(runtime, ctx, bundle, plan_obj, manifest_path)
        sys.exit(runtime._exit_from_plan(plan_obj))
    click.echo(ctx.obj["renderer"].render_plan(plan_obj))
    if plan_obj.is_clean:
        click.echo("nothing to do.")
        sys.exit(runtime.EXIT_OK)
    if plan_obj.conflicts and not options.allow_delete:
        for conflict in plan_obj.conflicts:
            if conflict.reason:
                click.echo(f"conflict: {conflict.reason}", err=True)
        click.echo(f"{len(plan_obj.conflicts)} conflict(s) must be resolved first.", err=True)
        sys.exit(runtime.EXIT_CONFLICT)
    if not options.auto_approve and not options.dry_run:
        if options.confirm is not None:
            if not options.confirm("Proceed?"):
                raise click.Abort()
        else:
            click.confirm("Proceed?", abort=True)
    provider_obj = bundle.provider
    try:
        outcomes = runtime._dispatch_apply_plan(
            bundle,
            provider_obj,
            plan_obj,
            provider_name=str(ctx.obj.get("provider", "mock")),
            manifest_path=manifest_path,
            dry_run=options.dry_run,
        )
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
    sys.exit(runtime.EXIT_OK)


def apply_envelope_manifest(
    runtime: ModuleType,
    ctx: click.Context,
    manifest_path: Path,
    *,
    envelope: Any,
    options: Any,
    state_from: Path | None,
) -> None:
    provider_name = str(ctx.obj.get("provider", "mock"))
    overrides = runtime._resolve_envelope_overrides(ctx, options)
    runtime._ensure_envelope_overrides(envelope, overrides, provider_name)
    entries: list[Any] = []
    cleanup_dirs: list[Path] = []
    cleanup_files: list[Path] = []
    try:
        for context in runtime.ordered_contexts(envelope.contexts):
            override = overrides.get(context.name)
            runtime._reset_envelope_provider_cache(ctx)
            with runtime.apply_context_env(override):
                context_manifest_path = runtime.materialize_context_manifest(manifest_path, context)
                cleanup_dirs.append(context_manifest_path.parent)
                resolved_path = runtime._resolve_credential_refs_to_tmpfile(context_manifest_path)
                if resolved_path != context_manifest_path:
                    cleanup_files.append(resolved_path)
                is_sealed = runtime._enforce_plaintext_credentials_allowed(
                    resolved_path,
                    allow_plaintext_credentials=options.allow_plaintext_credentials,
                )
                if is_sealed and not options.ack_sealed and not options.dry_run:
                    runtime._emit_sealed_manifest_ack_required()
                    sys.exit(runtime.EXIT_GENERIC)
                if state_from is not None and context.name == "vault":
                    runtime._maybe_seed_mock_from_state_manifest(ctx, state_from, resolved_path)
                plan_obj = runtime._build_plan(
                    ctx, resolved_path, allow_delete=options.allow_delete
                )
                bundle = ctx.obj["_plan_bundle"]
                entries.append(
                    runtime._EnvelopePlanEntry(
                        context=context,
                        manifest_path=resolved_path,
                        plan=plan_obj,
                        bundle=bundle,
                        override=override,
                    )
                )

        overall_exit = runtime.EXIT_OK
        for entry in entries:
            click.echo(f"\nContext: {entry.context.name}")
            click.echo(ctx.obj["renderer"].render_plan(entry.plan))
            overall_exit = max(overall_exit, runtime._exit_from_plan(entry.plan))
            if options.dry_run:
                if entry.bundle.k8s_eso is not None and provider_name != "mock":
                    runtime.K8sEsoProvider().apply_plan(entry.plan, dry_run=True)
                if entry.bundle.terraform is not None and provider_name != "mock":
                    runtime.TerraformProvider(workdir=manifest_path.parent).apply_plan(
                        entry.plan, dry_run=True
                    )
        if options.dry_run:
            sys.exit(overall_exit)

        if all(entry.plan.is_clean for entry in entries):
            click.echo("nothing to do.")
            sys.exit(runtime.EXIT_OK)
        for entry in entries:
            if entry.plan.conflicts and not options.allow_delete:
                for conflict in entry.plan.conflicts:
                    if conflict.reason:
                        click.echo(f"conflict: {conflict.reason}", err=True)
                click.echo(
                    f"{len(entry.plan.conflicts)} conflict(s) must be resolved first.",
                    err=True,
                )
                sys.exit(runtime.EXIT_CONFLICT)

        outcomes: list[Any] = []
        for entry in entries:
            if entry.plan.is_clean:
                continue
            if not options.auto_approve and not options.dry_run:
                if options.confirm is not None:
                    if not options.confirm(f"Proceed with {entry.context.name} context?"):
                        raise click.Abort()
                else:
                    click.confirm(f"Proceed with {entry.context.name} context?", abort=True)
            with runtime.apply_context_env(entry.override):
                chunk = runtime._dispatch_apply_plan(
                    entry.bundle,
                    entry.bundle.provider,
                    entry.plan,
                    provider_name=provider_name,
                    manifest_path=entry.manifest_path,
                    manifest_workdir=manifest_path.parent,
                    dry_run=options.dry_run,
                )
            for outcome in chunk:
                outcome.details.setdefault("context", entry.context.name)
            outcomes.extend(chunk)

        click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
        sys.exit(runtime.EXIT_OK)
    finally:
        for path in cleanup_files:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        for path in cleanup_dirs:
            shutil.rmtree(path, ignore_errors=True)


def _run_delivery_dry_run(
    runtime: ModuleType,
    ctx: click.Context,
    bundle: Any,
    plan_obj: Any,
    manifest_path: Path,
) -> None:
    if bundle.k8s_eso is not None:
        if ctx.obj.get("provider") != "mock":
            try:
                runtime.K8sEsoProvider().apply_plan(plan_obj, dry_run=True)
            except runtime.CapabilityError as exc:
                runtime._echo_capability_error("provider error", exc)
                sys.exit(runtime.EXIT_CAPABILITY)
        sys.exit(runtime.EXIT_OK)
    if bundle.terraform is not None:
        if ctx.obj.get("provider") != "mock":
            try:
                runtime.TerraformProvider(workdir=manifest_path.parent).apply_plan(
                    plan_obj, dry_run=True
                )
            except runtime.CapabilityError as exc:
                runtime._echo_capability_error("provider error", exc)
                sys.exit(runtime.EXIT_CAPABILITY)
        sys.exit(runtime.EXIT_OK)
