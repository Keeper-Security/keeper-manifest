"""keeperCMD adoption shim API."""

from __future__ import annotations

import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from keeper_manifest.shim._runtime import _capture_direct, _optional_path, _run_keeper_manifest_main
from keeper_manifest.shim._types import ImportResult, ShimCommandResult


@dataclass(frozen=True)
class _AdoptOptions:
    dry_run: bool
    auto_approve: bool
    skip_audit_verify: bool
    skip_sha256: bool
    suspect_threshold: int
    verbose: bool
    require_output_signature: bool
    signature_pubkey: Path | None
    signature_pubkey_keeper_record: str | None
    commander_config: Path | None


def _build_adopt_argv(
    manifest_path: Path | None,
    run_dir: Path,
    options: _AdoptOptions,
) -> list[str]:
    args = [
        "import-from-keepercmd",
        str(run_dir),
        "--suspect-threshold",
        str(options.suspect_threshold),
    ]
    flag_values = (
        (options.dry_run, "--dry-run"),
        (options.auto_approve, "--auto-approve"),
        (options.skip_audit_verify, "--skip-audit-verify"),
        (options.skip_sha256, "--skip-sha256"),
        (options.verbose, "--verbose"),
        (options.require_output_signature, "--require-output-signature"),
    )
    for enabled, flag in flag_values:
        if enabled:
            args.append(flag)
    option_pairs: tuple[tuple[str, str | Path | None], ...] = (
        ("--output", manifest_path),
        ("--signature-pubkey", options.signature_pubkey),
        ("--signature-pubkey-keeper-record", options.signature_pubkey_keeper_record),
        ("--commander-config", options.commander_config),
    )
    for flag, value in option_pairs:
        if value is not None:
            args.extend([flag, str(value)])
    return args


def _read_manifest_optional(path: Path | None) -> str | None:
    if path is None or not path.exists():
        return None
    return path.read_text(encoding="utf-8")


def _run_import_from_keepercmd(args: Sequence[str]) -> int | None:
    return _run_keeper_manifest_main(args)


def _build_adopt_options(
    *,
    dry_run: bool,
    auto_approve: bool,
    skip_audit_verify: bool,
    skip_sha256: bool,
    suspect_threshold: int,
    verbose: bool,
    require_output_signature: bool,
    signature_pubkey: str | Path | None,
    signature_pubkey_keeper_record: str | None,
    commander_config: str | Path | None,
) -> _AdoptOptions:
    return _AdoptOptions(
        dry_run,
        auto_approve,
        skip_audit_verify,
        skip_sha256,
        suspect_threshold,
        verbose,
        require_output_signature,
        _optional_path(signature_pubkey),
        signature_pubkey_keeper_record,
        _optional_path(commander_config),
    )


def _run_adopt_plan(
    run_dir: Path,
    output: Path | None,
    options: _AdoptOptions,
) -> ShimCommandResult:
    args = _build_adopt_argv(output, run_dir, options)
    return _capture_direct(args, lambda: _run_import_from_keepercmd(args))


def _adopt_result(
    result: ShimCommandResult,
    run_dir_path: Path,
    output_path: Path | None,
) -> ImportResult:
    return ImportResult(
        result.exit_code,
        result.stdout,
        result.stderr,
        result.args,
        run_dir_path,
        output_path,
        _read_manifest_optional(output_path),
    )


def _adopt_from_public_params(params: dict[str, Any]) -> ImportResult:
    run_dir_path = Path(params["run_dir"])
    output_path = _optional_path(params["output"])
    options = _build_adopt_options(
        dry_run=params["dry_run"],
        auto_approve=params["auto_approve"],
        skip_audit_verify=params["skip_audit_verify"],
        skip_sha256=params["skip_sha256"],
        suspect_threshold=params["suspect_threshold"],
        verbose=params["verbose"],
        require_output_signature=params["require_output_signature"],
        signature_pubkey=params["signature_pubkey"],
        signature_pubkey_keeper_record=params["signature_pubkey_keeper_record"],
        commander_config=params["commander_config"],
    )
    result = _run_adopt_plan(run_dir_path, output_path, options)
    return _adopt_result(result, run_dir_path, output_path)


def adopt(
    run_dir: str | Path,
    *,
    output: str | Path | None = None,
    dry_run: bool = True,
    auto_approve: bool = False,
    skip_audit_verify: bool = False,
    skip_sha256: bool = False,
    suspect_threshold: int = 0,
    verbose: bool = False,
    require_output_signature: bool = False,
    signature_pubkey: str | Path | None = None,
    signature_pubkey_keeper_record: str | None = None,
    commander_config: str | Path | None = None,
) -> ImportResult:
    """Adopt a keeperCMD run-dir into a Keeper Manifest manifest or ownership markers."""
    return _adopt_from_public_params(locals())


def import_from_keepercmd(*args: Any, **kwargs: Any) -> ImportResult:
    """DEPRECATED: use :func:`adopt`; retained until Keeper Manifest 3.0."""

    warnings.warn(
        "`import_from_keepercmd` is deprecated; use `keeper_manifest.shim.adopt` (will be removed in Keeper Manifest 3.0)",
        DeprecationWarning,
        stacklevel=2,
    )
    return adopt(*args, **kwargs)
