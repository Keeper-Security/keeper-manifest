"""Planning and apply shim API."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.planner import Plan, PreparedPlan
from keeper_manifest.shim._runtime import (
    _as_path,
    _capture_direct,
    _main_context,
    _optional_path,
    _validate_shim_arg,
)
from keeper_manifest.shim._types import ApplyResult

if TYPE_CHECKING:
    from keeper_manifest.cli.apply_envelope import ContextOverride


@dataclass(frozen=True)
class _ApplyOptions:
    dry_run: bool
    allow_delete: bool
    auto_approve: bool
    allow_plaintext_credentials: bool
    ack_sealed: bool
    provider: str
    folder_uid: str | None
    prebuilt_plan: Plan | PreparedPlan | None = None
    include_paths: tuple[Path, ...] = ()
    state_from: Path | None = None
    context_overrides: dict[str, ContextOverride] | None = None
    ksm_creds_record_uid: str | None = None
    allow_terraform_execution: bool = False


def _context_overrides(
    values: Sequence[str] | Mapping[str, Any] | None,
) -> dict[str, ContextOverride]:
    from keeper_manifest.cli.apply_envelope import parse_context_overrides

    return (
        dict(values)
        if isinstance(values, Mapping)
        else parse_context_overrides(tuple(values or ()))
    )


def plan(
    target_state: str | Path,
    *,
    allow_delete: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
    include_paths: Sequence[str | Path] = (),
    state_from: str | Path | None = None,
    context_overrides: Sequence[str] | Mapping[str, Any] | None = None,
    ksm_creds_record_uid: str | None = None,
    allow_terraform_execution: bool = False,
) -> Plan:
    """Build and return a Keeper Manifest ``Plan`` for ``target_state``."""

    from keeper_manifest.cli.main import (
        _clear_merged_manifest_context,
        _maybe_seed_mock_from_state_manifest,
        _prepare_manifest_source,
        build_plan,
    )

    with _main_context(provider, folder_uid, ksm_creds_record_uid=ksm_creds_record_uid) as ctx:
        ctx.obj["_apply_envelope_context_overrides"] = _context_overrides(context_overrides)
        ctx.obj["_allow_terraform_execution"] = allow_terraform_execution
        ctx.obj["_plan_state_from"] = _optional_path(state_from)
        cleanup: Path | None = None
        try:
            resolved, _, cleanup = _prepare_manifest_source(
                ctx,
                None if include_paths else _as_path(target_state),
                (_as_path(target_state), *(_as_path(p) for p in include_paths))
                if include_paths
                else (),
                materialize=bool(include_paths),
            )
            from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
                KeeperManifestSpecManifestV1,
            )
            from keeper_manifest.core.manifest import load_declarative_manifest
            from keeper_manifest.core.models_apply_envelope import ApplyEnvelopeManifestV1

            if not isinstance(
                load_declarative_manifest(resolved),
                (KeeperManifestSpecManifestV1, ApplyEnvelopeManifestV1),
            ):
                _maybe_seed_mock_from_state_manifest(ctx, _optional_path(state_from), resolved)
            return build_plan(ctx, resolved, allow_delete=allow_delete)
        finally:
            if cleanup is not None:
                from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

                try:
                    with km_fs.WorkspaceRoot(
                        cleanup.parent, label="merged manifest cleanup"
                    ) as cleanup_root:
                        km_fs.unlink_if_exists(cleanup_root, cleanup.name, label="merged manifest")
                except FileNotFoundError:
                    pass
            _clear_merged_manifest_context(ctx)


def _build_apply_argv(manifest_path: Path, options: _ApplyOptions) -> list[str]:
    args = ["apply", _validate_shim_arg(str(manifest_path), label="apply manifest_path")]
    if options.allow_delete:
        args.append("--allow-delete")
    if options.auto_approve:
        args.append("--auto-approve")
    if options.dry_run:
        args.append("--dry-run")
    if options.allow_plaintext_credentials:
        args.append("--allow-plaintext-credentials")
    if options.ack_sealed:
        args.append("--ack-sealed")
    if options.allow_terraform_execution:
        args.append("--allow-terraform-execution")
    if options.provider != "mock":
        args.extend(["--provider", _validate_shim_arg(options.provider, label="apply provider")])
    if options.folder_uid is not None:
        args.extend(
            ["--folder-uid", _validate_shim_arg(options.folder_uid, label="apply folder_uid")]
        )
    if options.ksm_creds_record_uid is not None:
        args = [
            "--ksm-creds-record-uid",
            _validate_shim_arg(options.ksm_creds_record_uid, label="apply ksm_creds_record_uid"),
            *args,
        ]
    if options.state_from is not None:
        args.extend(
            ["--state-from", _validate_shim_arg(str(options.state_from), label="apply state_from")]
        )
    for path in options.include_paths:
        args.extend(["--include", _validate_shim_arg(str(path), label="apply include_path")])
    return args


def _resolve_apply_manifest(
    plan_obj: Plan | PreparedPlan | str | Path, manifest_path: str | Path | None
) -> Path:
    resolved = (
        _as_path(plan_obj) if isinstance(plan_obj, (str, Path)) else _optional_path(manifest_path)
    )
    if resolved is None:
        raise ValueError("apply() requires a manifest path or manifest_path when plan is a Plan")
    return resolved


def _run_apply_manifest(resolved: Path, options: _ApplyOptions) -> ApplyResult:
    from keeper_manifest.cli.main import ApplyOptions, _apply_manifest

    args = _build_apply_argv(resolved, options)
    cli_options = ApplyOptions(
        allow_delete=options.allow_delete,
        auto_approve=options.auto_approve,
        dry_run=options.dry_run,
        allow_plaintext_credentials=options.allow_plaintext_credentials,
        ack_sealed=options.ack_sealed,
        folder_uid=options.folder_uid,
        prebuilt_plan=options.prebuilt_plan,
        include_paths=options.include_paths,
        state_from=options.state_from,
        context_overrides=options.context_overrides,
        ksm_creds_record_uid=options.ksm_creds_record_uid,
        allow_terraform_execution=options.allow_terraform_execution,
    )

    def invoke() -> Any:
        if options.dry_run:
            return _apply_manifest(resolved, options.provider, cli_options)
        import importlib

        from keeper_manifest.cli._apply.flow import run_apply_command_body

        runtime = importlib.import_module("keeper_manifest.cli.main")
        with _main_context(
            options.provider, options.folder_uid, ksm_creds_record_uid=options.ksm_creds_record_uid
        ) as ctx:
            ctx.obj["_apply_envelope_context_overrides"] = options.context_overrides or {}
            ctx.obj["_allow_terraform_execution"] = options.allow_terraform_execution
            if options.include_paths:
                ctx.obj["_manifest_include_paths"] = (resolved, *options.include_paths)
            return run_apply_command_body(
                runtime,
                ctx,
                resolved,
                cli_options,
                state_from=options.state_from,
                manifest_workdir=resolved.parent,
            )

    result = _capture_direct(args, invoke)
    return ApplyResult(
        result.exit_code, result.stdout, result.stderr, result.args, resolved, options.dry_run
    )


def apply(
    plan: Plan | PreparedPlan | str | Path,
    *,
    manifest_path: str | Path | None = None,
    dry_run: bool = False,
    allow_delete: bool = False,
    auto_approve: bool = False,
    allow_plaintext_credentials: bool = False,
    ack_sealed: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
    include_paths: Sequence[str | Path] = (),
    state_from: str | Path | None = None,
    context_overrides: Sequence[str] | Mapping[str, Any] | None = None,
    ksm_creds_record_uid: str | None = None,
    allow_terraform_execution: bool = False,
) -> ApplyResult:
    """Apply a Keeper Manifest manifest and return captured output plus exit code."""

    if not isinstance(plan, (str, Path, Plan, PreparedPlan)) and manifest_path is None:
        raise ValueError("apply() requires a manifest path or manifest_path when plan is a Plan")
    resolved = _resolve_apply_manifest(plan, manifest_path)
    options = _ApplyOptions(
        dry_run,
        allow_delete,
        auto_approve,
        allow_plaintext_credentials,
        ack_sealed,
        provider,
        folder_uid,
        plan if isinstance(plan, (Plan, PreparedPlan)) else None,
        tuple(_as_path(p) for p in include_paths),
        _optional_path(state_from),
        _context_overrides(context_overrides),
        ksm_creds_record_uid,
        allow_terraform_execution,
    )
    return _run_apply_manifest(resolved, options)
