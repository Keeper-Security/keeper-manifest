# ruff: noqa: F401,F403,F405
"""Keeper Manifest CLI entry point.

The Click root group and legacy compatibility names stay here. Command bodies,
plan/apply flow, manifest source handling, credential safety, and runtime
imports live in focused sibling modules so this file remains a thin shim.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import click
from click.core import ParameterSource

from keeper_manifest._obs import configure_json_logging, get_logger, log_event, set_correlation_id
from keeper_manifest.cli import _main_runtime
from keeper_manifest.cli.command_registration import (
    LazyCommandGroup,
    load_lazy_symbol,
    register_commands,
)
from keeper_manifest.cli.renderer import RichRenderer

if TYPE_CHECKING:
    from keeper_manifest.cli._envelope import EnvelopePlanEntry as _EnvelopePlanEntry
    from keeper_manifest.cli.apply_envelope import ContextOverride
    from keeper_manifest.cli.plan_context import PlanLoadBundle
    from keeper_manifest.core.diff import Change
    from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
        KeeperManifestSpecManifestV1,
    )
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.models_apply_envelope import ApplyEnvelopeManifestV1
    from keeper_manifest.core.planner import Plan, PreparedPlan
    from keeper_manifest.core.sharing_models import SharingManifestV1

_LOG = get_logger(__name__)

EXIT_OK = 0
EXIT_GENERIC = 1


@dataclass(frozen=True)
class ApplyOptions:
    """Options for applying a manifest through the in-process library path."""

    allow_delete: bool = False
    auto_approve: bool = False
    dry_run: bool = False
    allow_plaintext_credentials: bool = False
    ack_sealed: bool = False
    folder_uid: str | None = None
    confirm: Callable[[str], bool] | None = None
    context_overrides: dict[str, ContextOverride] | None = None
    prebuilt_plan: Plan | PreparedPlan | None = None
    state_from: Path | None = None
    include_paths: tuple[Path, ...] = ()
    ksm_creds_record_uid: str | None = None
    reconcile_journal: bool = False
    as_json: bool = False
    allow_terraform_execution: bool = False
    plan_file: Path | None = None
    expected_plan_sha256: str | None = None
    max_deletes: int | None = None
    allow_empty_delete: bool = False


# Exit 2 is intentionally overloaded: validate=schema invalid, plan/diff=changes present.
EXIT_CHANGES = 2
EXIT_SCHEMA = 2
EXIT_REF = 3
EXIT_CONFLICT = 4
EXIT_CAPABILITY = 5


def _clear_merged_manifest_context(ctx: click.Context) -> None:
    from keeper_manifest.cli._manifest_source import clear_merged_manifest_context

    return clear_merged_manifest_context(ctx)


def _write_manifest_document_tmp(document: Mapping[str, Any], *, suffix: str) -> Path:
    from keeper_manifest.cli._manifest_source import write_manifest_document_tmp

    return write_manifest_document_tmp(document, suffix=suffix)


def _prepare_manifest_source(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    *,
    materialize: bool = False,
) -> tuple[Path, Path, Path | None]:
    """Resolve a single manifest path or merged ``--include`` paths for plan/apply."""
    from keeper_manifest.cli._manifest_source import prepare_manifest_source

    return prepare_manifest_source(
        sys.modules[__name__],
        ctx,
        manifest_path,
        include_paths,
        materialize=materialize,
    )


def _scan_credential_leakage(manifest_path: Path) -> tuple[bool, list[Any]]:
    """Return sealed status and plain-text credential findings for a manifest."""
    from keeper_manifest.cli._credentials import scan_credential_leakage

    return scan_credential_leakage(manifest_path)


def _enforce_plaintext_credentials_allowed(
    manifest_path: Path,
    *,
    allow_plaintext_credentials: bool = False,
    quiet: bool = False,
) -> bool:
    """Fail closed for unsealed manifests with plain-text credentials."""
    from keeper_manifest.cli._credentials import enforce_plaintext_credentials_allowed

    return enforce_plaintext_credentials_allowed(
        sys.modules[__name__],
        manifest_path,
        allow_plaintext_credentials=allow_plaintext_credentials,
        quiet=quiet,
    )


def _warn_credential_leakage(manifest_path: Path, *, quiet: bool = False) -> bool:
    """Emit non-fatal plaintext-credential warnings and return sealed status."""
    from keeper_manifest.cli._credentials import warn_credential_leakage

    return warn_credential_leakage(sys.modules[__name__], manifest_path, quiet=quiet)


def _resolve_credential_refs_in_memory(manifest_path: Path) -> dict[str, Any] | None:
    """Resolve credential refs strictly in memory when present."""
    from keeper_manifest.cli._credentials import resolve_credential_refs_in_memory

    return resolve_credential_refs_in_memory(sys.modules[__name__], manifest_path)


def _reset_envelope_provider_cache(ctx: click.Context) -> None:
    from keeper_manifest.cli._envelope import reset_envelope_provider_cache

    return reset_envelope_provider_cache(ctx)


def _resolve_envelope_overrides(
    ctx: click.Context, options: ApplyOptions | None = None
) -> dict[str, ContextOverride]:
    from keeper_manifest.cli._envelope import resolve_envelope_overrides

    return resolve_envelope_overrides(ctx, options)


def _ensure_envelope_overrides(
    envelope: ApplyEnvelopeManifestV1,
    overrides: dict[str, ContextOverride],
    provider_name: str,
) -> None:
    from keeper_manifest.cli._envelope import ensure_envelope_overrides

    return ensure_envelope_overrides(
        sys.modules[__name__],
        envelope,
        overrides,
        provider_name,
    )


def _build_envelope_plans(
    ctx: click.Context,
    envelope: ApplyEnvelopeManifestV1,
    manifest_path: Path,
    *,
    allow_delete: bool,
    state_from: Path | None,
) -> tuple[list[_EnvelopePlanEntry], list[Path]]:
    from keeper_manifest.cli._envelope import build_envelope_plans

    return build_envelope_plans(
        sys.modules[__name__],
        ctx,
        envelope,
        manifest_path,
        allow_delete=allow_delete,
        state_from=state_from,
    )


_PLAN_CONTEXT_EXPORTS: frozenset[str] = frozenset(
    {
        "PlanLoadBundle",
        "_discover_optional_plan_state",
        "_epm_policy_live_rules_from_snapshot",
        "_vault_live_inputs",
    }
)

_PROVIDER_NAMES: tuple[str, ...] = (
    "MockProvider",
    "KsmMockProvider",
    "CommanderCliProvider",
    "CommanderServiceProvider",
)
_ORIG_MAIN_PROVIDERS: dict[str, Any] = {}
_SYNCED_FROM_MAIN: dict[str, Any] = {}


def _ensure_provider_patched(name: str, cls: Any) -> Any:
    if name == "MockProvider" and not hasattr(cls, "adopt_managed_companies"):
        setattr(cls, "adopt_managed_companies", _main_runtime._mock_adopt_managed_companies)
    return cls


def _sync_plan_context_provider_globals() -> None:
    from keeper_manifest.cli import plan_context as _pc

    main_mod = sys.modules[__name__]
    for name in _PROVIDER_NAMES:
        if name not in _ORIG_MAIN_PROVIDERS:
            orig_cls = _ensure_provider_patched(name, getattr(_main_runtime, name))
            _ORIG_MAIN_PROVIDERS[name] = orig_cls
            if name not in vars(main_mod):
                vars(main_mod)[name] = orig_cls
        orig_cls = _ORIG_MAIN_PROVIDERS[name]
        current_main_cls = getattr(main_mod, name)
        if current_main_cls is not orig_cls:
            setattr(_pc, name, current_main_cls)
            _SYNCED_FROM_MAIN[name] = current_main_cls
        elif name in _SYNCED_FROM_MAIN and getattr(_pc, name, None) is _SYNCED_FROM_MAIN[name]:
            setattr(_pc, name, orig_cls)
            del _SYNCED_FROM_MAIN[name]


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    from keeper_manifest.cli import plan_context as _pc

    _sync_plan_context_provider_globals()
    return _pc._make_provider(*args, **kwargs)


def _serialise_first_manifest(*args: Any, **kwargs: Any) -> dict[str, Any]:
    from keeper_manifest.cli import plan_context as _pc

    return _pc._serialise_first_manifest(*args, **kwargs)


def _load_plan_context(ctx: click.Context, manifest_path: Path) -> PlanLoadBundle:
    from keeper_manifest.cli import plan_context as _pc

    _sync_plan_context_provider_globals()
    return _pc._load_plan_context(
        ctx,
        manifest_path,
        make_provider=_make_provider,
    )


def _activate_ksm_login_helper(record_uid: str, *, ctx: click.Context | None = None) -> None:
    """Wire KSM login-helper env vars for this CLI invocation and restore on close."""
    previous = {
        "KEEPER_MANIFEST_LOGIN_HELPER": os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER"),
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID": os.environ.get(
            "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"
        ),
    }
    os.environ.setdefault("KEEPER_MANIFEST_LOGIN_HELPER", "ksm")
    os.environ.setdefault("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", record_uid)
    if ctx is not None:

        def _restore() -> None:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        ctx.call_on_close(_restore)


@click.group(cls=LazyCommandGroup, context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(package_name="keeper-manifest")
@click.option(
    "--provider",
    type=click.Choice(["mock", "commander", "service"]),
    default="mock",
    envvar="KEEPER_MANIFEST_PROVIDER",
    show_default=True,
)
@click.option(
    "--folder-uid", default=None, help="Keeper shared-folder UID scope (for commander provider)"
)
@click.option(
    "--ksm-creds-record-uid",
    "ksm_creds_record_uid",
    default=None,
    help=(
        "Load Commander admin credentials (login + password + oneTimeCode) "
        "from this KSM record UID. Equivalent to exporting "
        "KEEPER_MANIFEST_LOGIN_HELPER=ksm and "
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<uid>. Lets `apply --provider "
        "commander` run headlessly from CI / subagent contexts where the OS "
        "keychain (where Commander stashes clone_code by default) is not "
        "reachable. The KSM record must carry typed fields `login`, "
        "`password`, and `oneTimeCode` - same shape `msp-target-admin-bootstrap.v1` "
        "writes."
    ),
)
@click.pass_context
def main(
    ctx: click.Context,
    provider: str,
    folder_uid: str | None,
    ksm_creds_record_uid: str | None,
) -> None:
    """Keeper Manifest."""
    ctx.ensure_object(dict)
    configure_json_logging()
    ctx.obj["provider"] = provider
    ctx.obj["folder_uid"] = folder_uid
    ctx.obj["ksm_creds_record_uid"] = ksm_creds_record_uid
    if ksm_creds_record_uid:
        _activate_ksm_login_helper(ksm_creds_record_uid, ctx=ctx)
    _warn_if_ci_default_provider(ctx)
    ctx.obj["renderer"] = RichRenderer()
    ctx.obj["correlation_id"] = set_correlation_id()


def _warn_if_ci_default_provider(ctx: click.Context) -> None:
    """Warn CI callers when they are using the safe offline provider implicitly."""
    if not (
        os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") or os.environ.get("GITLAB_CI")
    ):
        return
    if ctx.get_parameter_source("provider") is not ParameterSource.DEFAULT:
        return
    click.echo(
        "[!] keeper-manifest: running in CI with --provider mock (offline).\n"
        "    Pass --provider commander for live writes.\n"
        "    Set KEEPER_MANIFEST_PROVIDER=commander to silence this warning.",
        err=True,
    )


def dispatch_main(
    ctx: click.Context,
    provider: str,
    folder_uid: str | None,
    ksm_creds_record_uid: str | None = None,
) -> None:
    """Initialize a Click context for public in-process CLI consumers."""
    ctx.ensure_object(dict)
    configure_json_logging()
    ctx.obj["provider"] = provider
    ctx.obj["folder_uid"] = folder_uid
    ctx.obj["ksm_creds_record_uid"] = ksm_creds_record_uid
    if ksm_creds_record_uid:
        _activate_ksm_login_helper(ksm_creds_record_uid, ctx=ctx)
    ctx.obj["renderer"] = RichRenderer()
    ctx.obj["correlation_id"] = set_correlation_id()
    log_event(
        _LOG,
        "cli.start",
        provider=provider,
        folder_uid_set=folder_uid is not None,
        command=ctx.invoked_subcommand or "",
    )


_dispatch_main = dispatch_main


def _apply_manifest(manifest_path: Path, provider: str, options: ApplyOptions) -> int:
    """In-process apply entry point used by the shim library."""
    with click.Context(main) as ctx:
        dispatch_main(ctx, provider, options.folder_uid, options.ksm_creds_record_uid)
        if options.context_overrides is not None:
            ctx.obj["_apply_envelope_context_overrides"] = options.context_overrides
        ctx.obj["_allow_terraform_execution"] = options.allow_terraform_execution
        cleanup: Path | None = None
        try:
            resolved, workdir, cleanup = _prepare_manifest_source(
                ctx,
                None if options.include_paths else manifest_path,
                (manifest_path, *options.include_paths) if options.include_paths else (),
                materialize=bool(options.include_paths),
            )
            from keeper_manifest.cli._apply.flow import run_apply_command_body

            try:
                run_apply_command_body(
                    sys.modules[__name__],
                    ctx,
                    resolved,
                    options,
                    state_from=options.state_from,
                    manifest_workdir=workdir,
                )
            except SystemExit as exc:
                return int(exc.code) if isinstance(exc.code, int) else 1
            return EXIT_OK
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


def _apply_manifest_with_context(
    ctx: click.Context,
    manifest_path: Path,
    options: ApplyOptions,
) -> int:
    """Core apply logic; returns an int exit code (catches SystemExit internally)."""
    try:
        _run_apply_command_body(ctx, manifest_path, options)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    return EXIT_OK


def _run_apply_command_body(
    ctx: click.Context,
    manifest_path: Path,
    options: ApplyOptions,
) -> None:
    """Shared body between the apply Click command and _apply_manifest_with_context."""
    from keeper_manifest.cli._apply.flow import run_apply_command_body

    return run_apply_command_body(sys.modules[__name__], ctx, manifest_path, options)


def _apply_envelope_manifest(
    ctx: click.Context,
    manifest_path: Path,
    *,
    envelope: ApplyEnvelopeManifestV1,
    options: ApplyOptions,
    state_from: Path | None,
) -> None:
    from keeper_manifest.cli._apply.flow import apply_envelope_manifest

    return apply_envelope_manifest(
        sys.modules[__name__],
        ctx,
        manifest_path,
        envelope=envelope,
        options=options,
        state_from=state_from,
    )


# ---------------------------------------------------------------------------
# shared helpers


def _build_plan(ctx: click.Context, manifest_path: Path, *, allow_delete: bool) -> Plan:
    from keeper_manifest.cli._plan.build import build_plan as _build_plan_impl

    return cast(
        "Plan",
        _build_plan_impl(
            sys.modules[__name__],
            ctx,
            manifest_path,
            allow_delete=allow_delete,
        ),
    )


def _enforce_lock_gate(ctx: click.Context, plan_obj: Plan, manifest_path: Path) -> None:
    from keeper_manifest.cli._plan.build import enforce_lock_gate

    return enforce_lock_gate(sys.modules[__name__], ctx, plan_obj, manifest_path)


def _maybe_seed_mock_from_state_manifest(
    ctx: click.Context,
    state_from: Path | None,
    target_manifest_path: Path,
) -> None:
    from keeper_manifest.cli._plan.build import maybe_seed_mock_from_state_manifest

    return maybe_seed_mock_from_state_manifest(
        sys.modules[__name__], ctx, state_from, target_manifest_path
    )


def _load_spec_state_manifest_for_mock(
    ctx: click.Context,
    state_from: Path | None,
) -> KeeperManifestSpecManifestV1 | None:
    from keeper_manifest.cli._plan.build import load_spec_state_manifest_for_mock

    return cast(
        KeeperManifestSpecManifestV1 | None,
        load_spec_state_manifest_for_mock(sys.modules[__name__], ctx, state_from),
    )


def build_plan(ctx: click.Context, manifest_path: Path, *, allow_delete: bool) -> Plan:
    """Build input-family plans through the shared in-process planning flow."""
    from keeper_manifest.cli._plan.flow import build_input_plan

    return build_input_plan(sys.modules[__name__], ctx, manifest_path, allow_delete=allow_delete)


def _dispatch_plan(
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
    """Extracted body of the ``plan`` command; monkeypatchable by tests."""
    from keeper_manifest.cli._plan.flow import dispatch_plan

    return dispatch_plan(
        sys.modules[__name__],
        ctx,
        manifest_path,
        allow_delete,
        as_json,
        output_format,
        provider_override,
        state_from,
        notify_webhook,
        dry_run,
        explain_plan,
    )


def _dispatch_diff(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    state_from: Path | None = None,
) -> None:
    """Extracted body of the ``diff`` command; monkeypatchable by tests."""
    from keeper_manifest.cli._plan.flow import dispatch_diff

    return dispatch_diff(
        sys.modules[__name__],
        ctx,
        manifest_path,
        allow_delete,
        state_from,
    )


def _build_sharing_changes(
    provider: Any,
    manifest: SharingManifestV1,
    *,
    allow_delete: bool,
    manifest_name: str | None = None,
) -> list[Change]:
    from keeper_manifest.cli._sharing import build_sharing_changes

    return build_sharing_changes(
        sys.modules[__name__],
        provider,
        manifest,
        allow_delete=allow_delete,
        manifest_name=manifest_name,
    )


def _sharing_live_rows_by_type(live: list[LiveRecord]) -> dict[str, list[dict[str, Any]]]:
    from keeper_manifest.cli._sharing import sharing_live_rows_by_type

    return sharing_live_rows_by_type(live)


_REGISTERED_COMMAND_SPECS = register_commands(main)

_LOCAL_PUBLIC_EXPORTS: tuple[str, ...] = (
    "ApplyOptions",
    "EXIT_CAPABILITY",
    "EXIT_CHANGES",
    "EXIT_CONFLICT",
    "EXIT_GENERIC",
    "EXIT_OK",
    "EXIT_REF",
    "EXIT_SCHEMA",
    "PlanLoadBundle",
    "PreparedPlan",
    "build_plan",
    "cli",
    "dispatch_main",
    "main",
)

__all__ = sorted(
    set(_LOCAL_PUBLIC_EXPORTS) | {n for n in _main_runtime.__all__ if not n.startswith("_")}
)


def __getattr__(name: str) -> Any:
    if name == "PreparedPlan":
        from keeper_manifest.core.planner import PreparedPlan as _PreparedPlan

        globals()[name] = _PreparedPlan
        return _PreparedPlan
    if name in _REGISTERED_COMMAND_SPECS:
        value = load_lazy_symbol(name)
        globals()[name] = value
        return value
    if name in _PLAN_CONTEXT_EXPORTS:
        from keeper_manifest.cli import plan_context as _pc

        value = getattr(_pc, name)
        globals()[name] = value
        return value
    if name in _main_runtime._LAZY_IMPORTS:
        value = getattr(_main_runtime, name)
        if name in _PROVIDER_NAMES:
            value = _ensure_provider_patched(name, value)
            _ORIG_MAIN_PROVIDERS.setdefault(name, value)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(
        set(globals())
        | set(_REGISTERED_COMMAND_SPECS)
        | set(_PLAN_CONTEXT_EXPORTS)
        | set(_main_runtime._LAZY_IMPORTS)
    )


# Click group alias for test compatibility
cli = main


if __name__ == "__main__":
    main()
