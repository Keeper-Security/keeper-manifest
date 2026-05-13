"""Planning and apply shim API."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from keeper_manifest.core.planner import Plan
from keeper_manifest.shim._runtime import _as_path, _capture_direct, _main_context, _optional_path
from keeper_manifest.shim._types import ApplyResult


@dataclass(frozen=True)
class _ApplyOptions:
    dry_run: bool
    allow_delete: bool
    auto_approve: bool
    provider: str
    folder_uid: str | None


def plan(
    target_state: str | Path,
    *,
    allow_delete: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
) -> Plan:
    """Build and return a Keeper Manifest ``Plan`` for ``target_state``."""

    from keeper_manifest.cli.main import build_plan

    with _main_context(provider, folder_uid) as ctx:
        return build_plan(ctx, _as_path(target_state), allow_delete=allow_delete)


def _build_apply_argv(manifest_path: Path, options: _ApplyOptions) -> list[str]:
    args = ["apply", str(manifest_path)]
    if options.allow_delete:
        args.append("--allow-delete")
    if options.auto_approve:
        args.append("--auto-approve")
    if options.dry_run:
        args.append("--dry-run")
    if options.provider != "mock":
        args.extend(["--provider", options.provider])
    if options.folder_uid is not None:
        args.extend(["--folder-uid", options.folder_uid])
    return args


def _resolve_apply_manifest(plan_obj: Plan | str | Path, manifest_path: str | Path | None) -> Path:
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
        folder_uid=options.folder_uid,
    )
    result = _capture_direct(args, lambda: _apply_manifest(resolved, options.provider, cli_options))
    return ApplyResult(
        result.exit_code, result.stdout, result.stderr, result.args, resolved, options.dry_run
    )


def apply(
    plan: Plan | str | Path,
    *,
    manifest_path: str | Path | None = None,
    dry_run: bool = True,
    allow_delete: bool = False,
    auto_approve: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
) -> ApplyResult:
    """Apply a Keeper Manifest manifest and return captured output plus exit code."""

    resolved = _resolve_apply_manifest(plan, manifest_path)
    options = _ApplyOptions(dry_run, allow_delete, auto_approve, provider, folder_uid)
    return _run_apply_manifest(resolved, options)
