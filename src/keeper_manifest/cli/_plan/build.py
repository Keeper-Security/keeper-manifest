"""Plan build helpers extracted from ``cli.main``."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import ModuleType
from typing import Literal, cast

import click

from keeper_manifest.core.errors import CollisionError
from keeper_manifest.core.planner import Plan


def build_plan(
    runtime: ModuleType,
    ctx: click.Context,
    manifest_path: Path,
    *,
    allow_delete: bool,
) -> Plan:
    try:
        bundle = runtime._load_plan_context(ctx, manifest_path)
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("provider error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    ctx.obj["_plan_bundle"] = bundle
    try:
        changes, capability_subject = runtime._dispatch_plan_changes(
            ctx,
            manifest_path,
            bundle,
            allow_delete=allow_delete,
        )
    except CollisionError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"conflict: {exc}")
        sys.exit(runtime.EXIT_CONFLICT)
    except runtime.OwnershipError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"ownership error: {exc}")
        sys.exit(runtime.EXIT_CAPABILITY)
    except runtime.CapabilityError as exc:
        runtime._echo_capability_error("discovery failed", exc)
        sys.exit(runtime.EXIT_CAPABILITY)

    try:
        capability_gaps = bundle.provider.unsupported_capabilities(capability_subject)
    except AttributeError:
        capability_gaps = []
    for reason in capability_gaps:
        changes.insert(
            0,
            runtime.Change(
                kind=runtime.ChangeKind.CONFLICT,
                uid_ref=None,
                resource_type="capability",
                title="unsupported-by-provider",
                reason=reason,
            ),
        )

    plan_sidecars = getattr(bundle.provider, "plan_sidecar_reconciliations", None)
    if callable(plan_sidecars):
        live_records = getattr(bundle, "live", ())
        try:
            sidecar_changes = plan_sidecars(capability_subject, live_records, changes)
        except runtime.OwnershipError as exc:
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_err(f"ownership error: {exc}")
            sys.exit(runtime.EXIT_CAPABILITY)
        except runtime.CapabilityError as exc:
            runtime._echo_capability_error("sidecar planning failed", exc)
            sys.exit(runtime.EXIT_CAPABILITY)
        if sidecar_changes:
            changes.extend(sidecar_changes)

    plan_obj = cast("Plan", runtime.core_build_plan(bundle.manifest_name, changes, bundle.order))
    plan_obj.allow_delete = allow_delete
    base_manifest_path = ctx.obj.get("_merged_manifest_base_path") or manifest_path
    try:
        plan_obj._source_path = str(Path(base_manifest_path).resolve())
    except OSError:
        plan_obj._source_path = str(base_manifest_path)
    source_digest = ctx.obj.get("_apply_source_digest") or ctx.obj.get("_plan_source_digest")
    if isinstance(source_digest, str) and source_digest.strip():
        plan_obj._source_digest = source_digest.strip().lower()
    else:
        import hashlib
        import json

        from keeper_manifest.core.boundaries import fs as km_fs

        include_paths_obj = ctx.obj.get("_manifest_include_paths")
        try:
            if include_paths_obj:
                inputs: list[dict[str, str]] = []
                for path in include_paths_obj:
                    canonical = Path(path).expanduser().resolve()
                    with km_fs.WorkspaceRoot(canonical.parent, label="manifest") as root:
                        raw = km_fs.read_bytes(root, canonical.name, label="manifest")
                    inputs.append(
                        {
                            "path": str(canonical),
                            "sha256": hashlib.sha256(raw).hexdigest(),
                        }
                    )
                if len(inputs) == 1:
                    plan_obj._source_digest = inputs[0]["sha256"]
                else:
                    plan_obj._source_digest = hashlib.sha256(
                        json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
                    ).hexdigest()
            else:
                raw_bytes = km_fs.read_bytes_limited(
                    manifest_path,
                    max_bytes=5 * 1024 * 1024,
                    label="manifest source",
                    limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                )
                plan_obj._source_digest = hashlib.sha256(raw_bytes).hexdigest()
        except (OSError, ValueError, km_fs.ResourceLimitError):
            pass
    if bundle.k8s_eso is not None:
        plan_obj._k8s_eso_manifest = bundle.k8s_eso
        live_bindings = ctx.obj.pop("_k8s_eso_live_bindings", None)
        if isinstance(live_bindings, dict):
            plan_obj._k8s_eso_live_bindings = dict(live_bindings)
    elif bundle.terraform is not None:
        plan_obj._terraform_manifest = bundle.terraform
        tf_digest = ctx.obj.pop("_terraform_workspace_digest", None)
        if isinstance(tf_digest, str) and tf_digest.strip():
            plan_obj._terraform_workspace_digest = tf_digest.strip().lower()
    enforce_lock_gate(runtime, ctx, plan_obj, manifest_path)
    return plan_obj


def enforce_lock_gate(
    runtime: ModuleType,
    ctx: click.Context,
    plan_obj: Plan,
    manifest_path: Path,
) -> None:
    """Apply lock intents to a computed plan."""
    intents = ctx.obj.get("_lock_intents") or {}
    if not intents:
        return
    from keeper_manifest.core.errors import LockedResourceError
    from keeper_manifest.core.locks import check_plan_against_locks

    mode_override: Literal["enforce", "warn", "off"] | None = None
    if (
        ctx.obj.get("_lock_plan_warn_only")
        and os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    ):
        mode_override = "warn"

    try:
        check_plan_against_locks(
            plan_obj,
            intents,
            manifest_path=str(manifest_path),
            mode_override=mode_override,
        )
    except LockedResourceError as exc:
        runtime._echo_capability_error("lock error", exc)
        sys.exit(runtime.EXIT_CAPABILITY)
    except NotImplementedError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"capability error: {runtime.redact(str(exc))}")
        sys.exit(runtime.EXIT_CAPABILITY)


def maybe_seed_mock_from_state_manifest(
    runtime: ModuleType,
    ctx: click.Context,
    state_from: Path | None,
    target_manifest_path: Path,
) -> None:
    """Hydrate MockProvider memory from ``state-from`` before planning target."""
    if state_from is None:
        return
    resolved_seed = state_from.expanduser().resolve()
    if not resolved_seed.is_file():
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"capability error: --state-from path does not exist ({state_from})")
        sys.exit(runtime.EXIT_CAPABILITY)
    if ctx.obj.get("provider", "mock") != "mock":
        click.echo(
            "capability error: state-from is mock-only (--state-from seeds the offline "
            "MockProvider); next_action: use `--provider mock` or omit --state-from",
            err=True,
        )
        sys.exit(runtime.EXIT_CAPABILITY)

    include_context = {
        key: ctx.obj.pop(key, None)
        for key in (
            "_manifest_include_paths",
            "_merged_manifest_base_path",
            "_merged_manifest_document",
            "_merged_lock_intents",
        )
    }
    try:
        seed_plan = runtime._build_plan(ctx, resolved_seed, allow_delete=True)
        bundle = ctx.obj["_plan_bundle"]
    finally:
        for key, value in include_context.items():
            if value is not None:
                ctx.obj[key] = value
    if bundle.vault is None:
        click.echo(
            "capability error: --state-from seeding supports keeper-vault.v1 manifests "
            "only (offline lock/delete demos against MockProvider vault state); "
            "next_action: use a keeper-vault YAML or omit --state-from",
            err=True,
        )
        sys.exit(runtime.EXIT_CAPABILITY)

    bundle.provider.apply_plan(seed_plan, dry_run=False)

    mock_provider = bundle.provider
    if isinstance(mock_provider, runtime.MockProvider):
        mock_provider.restamp_managed_manifest_name(target_manifest_path.stem)

    ctx.obj.pop("_plan_bundle", None)
    ctx.obj.pop("_lock_intents", None)


def load_spec_state_manifest_for_mock(
    runtime: ModuleType,
    ctx: click.Context,
    state_from: Path | None,
) -> object | None:
    """Load ``--state-from`` for keeper-manifest-spec mock plan/diff."""
    if state_from is None:
        return None
    resolved_seed = state_from.expanduser().resolve()
    if not resolved_seed.is_file():
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"capability error: --state-from path does not exist ({state_from})")
        sys.exit(runtime.EXIT_CAPABILITY)
    if ctx.obj.get("provider", "mock") != "mock":
        click.echo(
            "capability error: state-from is mock-only (--state-from seeds offline state); "
            "next_action: use `--provider mock` or omit --state-from",
            err=True,
        )
        sys.exit(runtime.EXIT_CAPABILITY)
    try:
        typed = runtime.load_declarative_manifest(resolved_seed)
    except Exception as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(
            "capability error: --state-from for keeper-manifest-spec.v1 must be a "
            f"valid keeper-manifest-spec.v1 manifest ({type(exc).__name__})"
        )
        sys.exit(runtime.EXIT_CAPABILITY)
    if not isinstance(typed, runtime.KeeperManifestSpecManifestV1):
        click.echo(
            "capability error: --state-from for keeper-manifest-spec.v1 requires another "
            "keeper-manifest-spec.v1 manifest; next_action: use a spec manifest or omit "
            "--state-from",
            err=True,
        )
        sys.exit(runtime.EXIT_CAPABILITY)
    return typed
