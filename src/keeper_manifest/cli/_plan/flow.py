"""Plan/diff command flow extracted from ``cli.main``."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import click

from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.boundaries import untrusted_input as km_untrusted
from keeper_manifest.core.interfaces import ContextIdentity
from keeper_manifest.core.planner import Plan, PreparedPlan


def _resolve_plan_out_identity(
    ctx: click.Context,
    manifest_path: Path,
    provider_name: str,
) -> Any:
    bundle = ctx.obj.get("_plan_bundle")
    provider = (
        getattr(bundle, "provider", None) if bundle is not None else ctx.obj.get("_plan_provider")
    )
    if bundle is not None and provider is not None:
        from keeper_manifest.providers._commander.provider_helpers import (  # noqa: PLC0415
            _durable_context_for_bundle,
        )

        return _durable_context_for_bundle(
            provider,
            bundle,
            provider_name,
            workdir=ctx.obj.get("_manifest_workdir") or manifest_path.parent,
        )
    if provider is not None:
        durable_fn = getattr(provider, "_durable_context_identity", None)
        if callable(durable_fn):
            return durable_fn()
        runtime_fn = getattr(provider, "_runtime_context_identity", None)
        if callable(runtime_fn):
            return runtime_fn()
    if provider_name == "mock":
        return DurableContextIdentity(provider="mock")
    return None


def _write_prepared_plan_artifact(
    runtime: ModuleType,
    ctx: click.Context,
    plan_obj: Plan,
    manifest_path: Path,
) -> tuple[Path, str] | None:
    out_path = ctx.obj.pop("_plan_out_path", None)
    source_digest = ctx.obj.pop("_plan_source_digest", None)
    if out_path is None:
        return None
    provider_name = str(ctx.obj.get("provider", "mock"))
    ctx_identity = _resolve_plan_out_identity(ctx, manifest_path, provider_name)
    if provider_name != "mock":
        ident_tenant = str(getattr(ctx_identity, "tenant_id", "") or "").strip()
        ident_principal = str(getattr(ctx_identity, "principal", "") or "").strip()
        if (
            not isinstance(ctx_identity, (ContextIdentity, DurableContextIdentity))
            or getattr(ctx_identity, "account_binding_verified", False) is not True
            or not ident_tenant
            or not ident_principal
        ):
            raise runtime.CapabilityError(
                reason="live plan --out requires a provider-verified tenant and principal context"
            )
        tenant_id = ident_tenant
        mc_context_id = str(getattr(ctx_identity, "target_mc", "") or "").strip() or None
    else:
        tenant_id = str(
            getattr(ctx_identity, "tenant_id", "") or ctx.obj.get("tenant_id") or "mock"
        )
        mc_context_id = (
            str(getattr(ctx_identity, "target_mc", "") or ctx.obj.get("mc_context_id") or "")
            or None
        )
    out_target = Path(out_path).expanduser()
    out_str = os.fspath(out_target)
    if out_str.endswith(("/", "\\")) or not out_target.name or out_target.name in {".", ".."}:
        raise ValueError("prepared plan --out path must name a file, not a directory")
    prepared = PreparedPlan.from_plan(plan_obj, context=ctx_identity)
    with km_fs.OperatorOutputRoot(out_target.parent, label="prepared plan") as out_root:
        return km_untrusted.write_prepared_plan(
            out_root,
            out_target.name,
            prepared,
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            max_deletes=len(plan_obj.deletes),
            manifest_sha256=source_digest if isinstance(source_digest, str) else None,
        )


def build_input_plan(
    runtime: Any,
    ctx: click.Context,
    manifest_path: Path,
    *,
    allow_delete: bool,
) -> Plan:
    """Build library and CLI plans with the same input-family and lock handling."""
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    typed = runtime.load_declarative_manifest(manifest_path)
    state_from = ctx.obj.get("_plan_state_from")
    if isinstance(typed, runtime.KeeperManifestSpecManifestV1):
        from keeper_manifest.cli._plan_context_helpers import _read_plan_lock_intents
        from keeper_manifest.providers.keeper_manifest_spec_provider import spec_provider_for_cli

        state = runtime._load_spec_state_manifest_for_mock(ctx, state_from)
        provider = spec_provider_for_cli(
            provider_name=ctx.obj.get("provider", "mock"),
            manifest_name=typed.name,
            folder_uid=ctx.obj.get("folder_uid"),
            state_manifest=state,
        )
        ctx.obj["_plan_provider"] = provider
        result = provider.plan(typed, allow_delete=allow_delete)
        _read_plan_lock_intents(ctx, manifest_path, use_merged_document=False)
        runtime._enforce_lock_gate(ctx, result, manifest_path)
        return result
    if isinstance(typed, runtime.ApplyEnvelopeManifestV1):
        entries, cleanup_paths = runtime._build_envelope_plans(
            ctx, typed, manifest_path, allow_delete=allow_delete, state_from=state_from
        )
        try:
            return Plan(
                typed.name or manifest_path.stem,
                [change for entry in entries for change in entry.plan.changes],
                [ref for entry in entries for ref in entry.plan.order],
                allow_delete=allow_delete,
            )
        finally:
            for path in cleanup_paths:
                km_fs.rmtree_no_follow(path.parent, ignore_errors=True)
    return runtime._build_plan(ctx, manifest_path, allow_delete=allow_delete)


def dispatch_plan(
    runtime: ModuleType,
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    as_json: bool = False,
    output_format: str | None = None,
    provider_override: str | None = None,
    state_from: Path | None = None,
    notify_webhook: str | None = None,
    dry_run: bool = False,
    explain_plan: bool = False,
) -> None:
    """Run the implementation body for the Click ``plan`` command."""
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    runtime.log_event(
        runtime._LOG, "cli.plan.start", manifest=str(manifest_path), allow_delete=allow_delete
    )
    if notify_webhook:
        try:
            runtime._validate_notify_webhook_url(notify_webhook)
        except runtime.CapabilityError as exc:
            runtime._echo_capability_error("capability error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
    try:
        resolved_format = runtime._resolve_plan_output_format(as_json, output_format)
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("capability error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    if resolved_format != "json":
        runtime.warn_if_mock_provider_skips_discovery(ctx.obj.get("provider", "mock"))
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    explain_plan = bool(explain_plan or ctx.obj.pop("_explain_plan", False))

    try:
        typed_early_plan = runtime.load_declarative_manifest(manifest_path)
    except Exception:
        typed_early_plan = None
    if isinstance(typed_early_plan, runtime.KeeperManifestSpecManifestV1):
        _dispatch_spec_plan(
            runtime,
            ctx,
            typed_early_plan,
            manifest_path,
            allow_delete=allow_delete,
            state_from=state_from,
            resolved_format=resolved_format,
            explain_plan=explain_plan,
            notify_webhook=notify_webhook,
            dry_run=dry_run,
        )

    if isinstance(typed_early_plan, runtime.ApplyEnvelopeManifestV1):
        if ctx.obj.get("_plan_out_path") is not None:
            ctx.obj.pop("_plan_out_path", None)
            ctx.obj.pop("_plan_source_digest", None)
            runtime._echo_capability_error(
                "capability error",
                runtime.CapabilityError(
                    reason="plan --out is not supported for multi-context apply-envelope manifests"
                ),
            )
            sys.exit(runtime.EXIT_CAPABILITY)
        _dispatch_envelope_plan(
            runtime,
            ctx,
            typed_early_plan,
            manifest_path,
            allow_delete=allow_delete,
            state_from=state_from,
            resolved_format=resolved_format,
            explain_plan=explain_plan,
            notify_webhook=notify_webhook,
            dry_run=dry_run,
        )

    runtime._maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    plan_obj = runtime._build_plan(ctx, manifest_path, allow_delete=allow_delete)
    runtime.log_event(runtime._LOG, "plan.computed", manifest=str(manifest_path))
    try:
        written_plan = _write_prepared_plan_artifact(runtime, ctx, plan_obj, manifest_path)
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    except (OSError, ValueError) as exc:
        km_output.emit_err(f"plan --out failed: {exc}")
        sys.exit(runtime.EXIT_CAPABILITY)
    plan_dict = _render_plan(
        runtime,
        ctx,
        plan_obj,
        manifest_path,
        resolved_format=resolved_format,
        explain_plan=explain_plan,
        allow_delete=allow_delete,
        written_plan=written_plan,
    )
    if notify_webhook and not dry_run and not plan_obj.is_clean:
        runtime._maybe_notify_webhook(plan_dict, notify_webhook)
    sys.exit(runtime._exit_from_plan(plan_obj))


def dispatch_diff(
    runtime: ModuleType,
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    state_from: Path | None = None,
) -> None:
    """Run the implementation body for the Click ``diff`` command."""
    runtime.warn_if_mock_provider_skips_discovery(ctx.obj.get("provider", "mock"))
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"

    try:
        typed_early_diff = runtime.load_declarative_manifest(manifest_path)
    except Exception:
        typed_early_diff = None
    if isinstance(typed_early_diff, runtime.KeeperManifestSpecManifestV1):
        state_manifest = runtime._load_spec_state_manifest_for_mock(ctx, state_from)
        from keeper_manifest.providers.keeper_manifest_spec_provider import (
            spec_provider_for_cli as spec_provider_for_cli_diff,
        )

        provider_name = ctx.obj.get("provider", "mock")
        try:
            spec_provider_diff = spec_provider_for_cli_diff(
                provider_name=provider_name,
                manifest_name=typed_early_diff.name,
                folder_uid=ctx.obj.get("folder_uid"),
                state_manifest=state_manifest,
            )
        except runtime.CapabilityError as exc:
            runtime._echo_capability_error("capability error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        try:
            spec_plan_diff = spec_provider_diff.plan(typed_early_diff, allow_delete=allow_delete)
        except runtime.CapabilityError as exc:
            runtime._echo_capability_error("provider error", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        runtime.log_event(runtime._LOG, "diff.computed", manifest=str(manifest_path))
        km_output.emit_terminal_raw(ctx.obj["renderer"].render_diff(spec_plan_diff))
        sys.exit(runtime._exit_from_plan(spec_plan_diff))

    if isinstance(typed_early_diff, runtime.ApplyEnvelopeManifestV1):
        entries, cleanup_paths = runtime._build_envelope_plans(
            ctx,
            typed_early_diff,
            manifest_path,
            allow_delete=allow_delete,
            state_from=state_from,
        )
        try:
            overall_exit = runtime.EXIT_OK
            for entry in entries:
                km_output.emit_terminal_raw(f"\nContext: {entry.context.name}")
                km_output.emit_terminal_raw(ctx.obj["renderer"].render_diff(entry.plan))
                overall_exit = max(overall_exit, runtime._exit_from_plan(entry.plan))
            sys.exit(overall_exit)
        finally:
            for path in cleanup_paths:
                km_fs.rmtree_no_follow(path.parent, ignore_errors=True)

    runtime._maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    plan_obj = runtime._build_plan(ctx, manifest_path, allow_delete=allow_delete)
    runtime.log_event(runtime._LOG, "diff.computed", manifest=str(manifest_path))
    km_output.emit_terminal_raw(ctx.obj["renderer"].render_diff(plan_obj))
    sys.exit(runtime._exit_from_plan(plan_obj))


def _dispatch_spec_plan(
    runtime: ModuleType,
    ctx: click.Context,
    typed_early_plan: Any,
    manifest_path: Path,
    *,
    allow_delete: bool,
    state_from: Path | None,
    resolved_format: str,
    explain_plan: bool,
    notify_webhook: str | None,
    dry_run: bool,
) -> None:
    ctx.obj["_plan_state_from"] = state_from
    try:
        plan_obj = build_input_plan(runtime, ctx, manifest_path, allow_delete=allow_delete)
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    runtime.log_event(runtime._LOG, "plan.computed", manifest=str(manifest_path))
    try:
        written_plan = _write_prepared_plan_artifact(runtime, ctx, plan_obj, manifest_path)
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    except (OSError, ValueError) as exc:
        km_output.emit_err(f"plan --out failed: {exc}")
        sys.exit(runtime.EXIT_CAPABILITY)
    plan_dict = _render_plan(
        runtime,
        ctx,
        plan_obj,
        manifest_path,
        resolved_format=resolved_format,
        explain_plan=explain_plan,
        allow_delete=allow_delete,
        written_plan=written_plan,
    )
    if notify_webhook and not dry_run and not plan_obj.is_clean:
        runtime._maybe_notify_webhook(plan_dict, notify_webhook)
    sys.exit(runtime._exit_from_plan(plan_obj))


def _dispatch_envelope_plan(
    runtime: ModuleType,
    ctx: click.Context,
    typed_early_plan: Any,
    manifest_path: Path,
    *,
    allow_delete: bool,
    state_from: Path | None,
    resolved_format: str,
    explain_plan: bool,
    notify_webhook: str | None,
    dry_run: bool,
) -> None:
    entries, cleanup_paths = runtime._build_envelope_plans(
        ctx,
        typed_early_plan,
        manifest_path,
        allow_delete=allow_delete,
        state_from=state_from,
    )
    try:
        plan_dicts: dict[str, dict[str, object]] = {}
        summary_by_context: dict[str, dict[str, int]] = {}
        overall_exit = runtime.EXIT_OK
        for entry in entries:
            plan_dict = (
                runtime._plan_to_dict(entry.plan, explain=True, allow_delete=allow_delete)
                if explain_plan
                else runtime._plan_to_dict(entry.plan)
            )
            plan_dicts[entry.context.name] = plan_dict
            summary_by_context[entry.context.name] = plan_dict["summary"]
            overall_exit = max(overall_exit, runtime._exit_from_plan(entry.plan))
        payload = {
            "schema": runtime.APPLY_ENVELOPE_FAMILY,
            "manifest_name": typed_early_plan.name or manifest_path.stem,
            "context_order": [entry.context.name for entry in entries],
            "summary_by_context": summary_by_context,
            "plans": plan_dicts,
        }
        if resolved_format == "json":
            km_output.emit_json(payload, indent=2)
        elif resolved_format == "atlantis":
            for entry in entries:
                km_output.emit_terminal_raw(f"\nContext: {entry.context.name}")
                km_output.emit_terminal_raw(
                    runtime._render_atlantis_plan(entry.plan, entry.manifest_path)
                )
        elif resolved_format == "github-comment":
            for entry in entries:
                km_output.emit_terminal_raw(f"\nContext: {entry.context.name}")
                km_output.emit_terminal_raw(
                    runtime._render_github_comment_plan(entry.plan, entry.manifest_path)
                )
        elif explain_plan:
            for entry in entries:
                km_output.emit_terminal_raw(f"\nContext: {entry.context.name}")
                km_output.emit_terminal_raw(
                    runtime.render_explained_plan(entry.plan, allow_delete=allow_delete)
                )
        else:
            for entry in entries:
                km_output.emit_terminal_raw(f"\nContext: {entry.context.name}")
                km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(entry.plan))
        if notify_webhook and not dry_run and overall_exit == runtime.EXIT_CHANGES:
            runtime._maybe_notify_webhook(payload, notify_webhook)
        sys.exit(overall_exit)
    finally:
        for path in cleanup_paths:
            km_fs.rmtree_no_follow(path.parent, ignore_errors=True)


def _render_plan(
    runtime: ModuleType,
    ctx: click.Context,
    plan_obj: object,
    manifest_path: Path,
    *,
    resolved_format: str,
    explain_plan: bool,
    allow_delete: bool,
    written_plan: tuple[Path, str] | None = None,
) -> dict[str, object]:
    if explain_plan:
        plan_dict = runtime._plan_to_dict(plan_obj, explain=True, allow_delete=allow_delete)
    else:
        plan_dict = runtime._plan_to_dict(plan_obj)
    if written_plan is not None:
        written_path, plan_sha256 = written_plan
        plan_dict["plan_out"] = str(written_path)
        plan_dict["plan_sha256"] = plan_sha256
    if resolved_format == "json":
        km_output.emit_json(plan_dict, indent=2)
    elif resolved_format == "atlantis":
        km_output.emit_terminal_raw(runtime._render_atlantis_plan(plan_obj, manifest_path))
    elif resolved_format == "github-comment":
        km_output.emit_terminal_raw(runtime._render_github_comment_plan(plan_obj, manifest_path))
    elif explain_plan:
        km_output.emit_terminal_raw(
            runtime.render_explained_plan(plan_obj, allow_delete=allow_delete)
        )
    else:
        km_output.emit_terminal_raw(ctx.obj["renderer"].render_plan(plan_obj))
    if written_plan is not None and resolved_format != "json":
        written_path, plan_sha256 = written_plan
        km_output.emit_terminal(f"Prepared plan written to {written_path} (sha256: {plan_sha256})")
    return plan_dict
