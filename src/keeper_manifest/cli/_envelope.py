"""Apply-envelope planning helpers shared by plan/diff/apply flows."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import click


@dataclass(frozen=True)
class EnvelopePlanEntry:
    context: Any
    manifest_path: Path
    plan: Any
    bundle: Any
    override: Any | None


def plan_summary(plan: Any) -> dict[str, int]:
    return {
        "create": len(plan.creates),
        "update": len(plan.updates),
        "delete": len(plan.deletes),
        "conflict": len(plan.conflicts),
        "noop": len(plan.noops),
        "skip": len(getattr(plan, "skips", ())),
    }


def reset_envelope_provider_cache(ctx: click.Context) -> None:
    ctx.obj.pop("_provider_instance", None)
    ctx.obj.pop("_ksm_provider_instance", None)


def resolve_envelope_overrides(
    ctx: click.Context,
    options: Any | None = None,
) -> dict[str, Any]:
    if options and options.context_overrides is not None:
        return dict(options.context_overrides)
    raw = ctx.obj.get("_apply_envelope_context_overrides") or {}
    return dict(raw)


def ensure_envelope_overrides(
    runtime: ModuleType,
    envelope: Any,
    overrides: dict[str, Any],
    provider_name: str,
) -> None:
    if provider_name == "service":
        raise runtime.CapabilityError(
            reason=f"{runtime.APPLY_ENVELOPE_FAMILY} does not support service provider",
            next_action="use --provider commander or --provider mock for apply envelopes",
        )
    context_names = {context.name for context in envelope.contexts}
    extra = sorted(set(overrides) - context_names)
    if extra:
        raise click.UsageError(
            f"unused --context overrides for {', '.join(extra)} "
            f"(manifest contexts: {', '.join(sorted(context_names))})"
        )
    if provider_name != "mock":
        missing = [name for name in context_names if name not in overrides]
        if missing:
            raise click.UsageError(
                "missing --context overrides for "
                + ", ".join(sorted(missing))
                + " (example: --context msp=/path/to/config.json)"
            )
    for name, override in overrides.items():
        if override.config_path is not None and not override.config_path.is_file():
            raise click.UsageError(
                f"--context {name} config path does not exist: {override.config_path}"
            )
        if override.config_path is not None and override.ksm_record_uid is not None:
            raise click.UsageError(f"--context {name} cannot combine config and ksm overrides")


def build_envelope_plans(
    runtime: ModuleType,
    ctx: click.Context,
    envelope: Any,
    manifest_path: Path,
    *,
    allow_delete: bool,
    state_from: Path | None,
) -> tuple[list[Any], list[Path]]:
    provider_name = str(ctx.obj.get("provider", "mock"))
    overrides = runtime._resolve_envelope_overrides(ctx)
    runtime._ensure_envelope_overrides(envelope, overrides, provider_name)
    entries: list[Any] = []
    cleanup_paths: list[Path] = []
    for context in runtime.ordered_contexts(envelope.contexts):
        override = overrides.get(context.name)
        runtime._reset_envelope_provider_cache(ctx)
        with runtime.apply_context_env(override):
            context_manifest_path = runtime.materialize_context_manifest(manifest_path, context)
            cleanup_paths.append(context_manifest_path)
            if state_from is not None and context.name == "vault":
                runtime._maybe_seed_mock_from_state_manifest(ctx, state_from, context_manifest_path)
            plan_obj = runtime._build_plan(ctx, context_manifest_path, allow_delete=allow_delete)
            bundle = ctx.obj["_plan_bundle"]
            entries.append(
                runtime._EnvelopePlanEntry(
                    context=context,
                    manifest_path=context_manifest_path,
                    plan=plan_obj,
                    bundle=bundle,
                    override=override,
                )
            )
    return entries, cleanup_paths
