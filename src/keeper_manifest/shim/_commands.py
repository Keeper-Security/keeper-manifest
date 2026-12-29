"""Small command-wrapper shim APIs."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from keeper_manifest.shim._runtime import (
    _as_path,
    _capture_direct,
    _optional_path,
    _run_click_command,
    _run_keeper_manifest_main,
    _validate_report_args,
    _validate_shim_arg,
    _with_provider_args,
)
from keeper_manifest.shim._types import ShimCommandResult, VerifyResult


def verify(
    run_dir: str | Path,
    *,
    strict: bool = False,
    require_output_signature: bool = False,
    signature_pubkey: str | Path | None = None,
    signature_pubkey_keeper_record: str | None = None,
) -> VerifyResult:
    """Verify legacy migration run-dir integrity."""

    from keeper_manifest.cli.cmd_verify import verify_cmd

    run_dir_path = _as_path(run_dir)
    args = ["verify", _validate_shim_arg(str(run_dir_path), label="verify run_dir")]
    if strict:
        args.append("--strict")
    if require_output_signature:
        args.append("--require-output-signature")
    if (signature_path := _optional_path(signature_pubkey)) is not None:
        args.extend(
            [
                "--signature-pubkey",
                _validate_shim_arg(str(signature_path), label="signature_pubkey"),
            ]
        )
    if signature_pubkey_keeper_record is not None:
        args.extend(
            [
                "--signature-pubkey-keeper-record",
                _validate_shim_arg(
                    signature_pubkey_keeper_record, label="signature_pubkey_keeper_record"
                ),
            ]
        )
    result = _capture_direct(
        args, lambda: _run_click_command(verify_cmd, args[1:], "keeper-manifest verify")
    )
    return VerifyResult(result.exit_code, result.stdout, result.stderr, result.args, run_dir_path)


def diff(
    manifest_path: str | Path,
    *,
    allow_delete: bool = False,
    provider: str = "mock",
    folder_uid: str | None = None,
    state_from: str | Path | None = None,
    context_overrides: Sequence[str] = (),
    ksm_creds_record_uid: str | None = None,
    allow_terraform_execution: bool = False,
) -> ShimCommandResult:
    """Render a field-level Keeper Manifest diff for ``manifest_path``."""

    manifest = _as_path(manifest_path)
    safe_manifest = _validate_shim_arg(str(manifest), label="diff manifest_path")
    safe_provider = _validate_shim_arg(provider, label="diff provider")
    safe_folder = (
        _validate_shim_arg(folder_uid, label="diff folder_uid") if folder_uid is not None else None
    )
    args = _with_provider_args(["diff", safe_manifest], safe_provider, safe_folder)
    if ksm_creds_record_uid is not None:
        args = [
            "--ksm-creds-record-uid",
            _validate_shim_arg(ksm_creds_record_uid, label="diff ksm_creds_record_uid"),
            *args,
        ]
    if state_from is not None:
        args.extend(["--state-from", _validate_shim_arg(str(state_from), label="diff state_from")])
    for override in context_overrides:
        args.extend(["--context", _validate_shim_arg(override, label="diff context")])
    if allow_delete:
        args.append("--allow-delete")
    if allow_terraform_execution:
        args.append("--allow-terraform-execution")
    return _capture_direct(args, lambda: _run_keeper_manifest_main(args))


def report(
    command: str,
    report_args: Sequence[str] = (),
    *,
    provider: str = "mock",
    folder_uid: str | None = None,
    ksm_creds_record_uid: str | None = None,
) -> ShimCommandResult:
    """Run a read-only ``keeper-manifest report`` subcommand and capture its output."""

    safe_command = _validate_shim_arg(command, label="report command")
    safe_provider = _validate_shim_arg(provider, label="report provider")
    safe_folder = (
        _validate_shim_arg(folder_uid, label="report folder_uid")
        if folder_uid is not None
        else None
    )
    safe_report_args = _validate_report_args(report_args)
    args = _with_provider_args(
        ["report", safe_command, *safe_report_args],
        safe_provider,
        safe_folder,
    )
    if ksm_creds_record_uid is not None:
        args = [
            "--ksm-creds-record-uid",
            _validate_shim_arg(ksm_creds_record_uid, label="report ksm_creds_record_uid"),
            *args,
        ]
    return _capture_direct(args, lambda: _run_keeper_manifest_main(args))
