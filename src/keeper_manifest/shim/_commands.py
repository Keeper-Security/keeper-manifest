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
    args = ["verify", str(run_dir_path)]
    if strict:
        args.append("--strict")
    if require_output_signature:
        args.append("--require-output-signature")
    if (signature_path := _optional_path(signature_pubkey)) is not None:
        args.extend(["--signature-pubkey", str(signature_path)])
    if signature_pubkey_keeper_record is not None:
        args.extend(["--signature-pubkey-keeper-record", signature_pubkey_keeper_record])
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
    args = _with_provider_args(["diff", str(manifest)], provider, folder_uid)
    if ksm_creds_record_uid is not None:
        args = ["--ksm-creds-record-uid", ksm_creds_record_uid, *args]
    if state_from is not None:
        args.extend(["--state-from", str(state_from)])
    for override in context_overrides:
        args.extend(["--context", override])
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

    args = _with_provider_args(
        ["report", command, *(str(arg) for arg in report_args)],
        provider,
        folder_uid,
    )
    if ksm_creds_record_uid is not None:
        args = ["--ksm-creds-record-uid", ksm_creds_record_uid, *args]
    return _capture_direct(args, lambda: _run_keeper_manifest_main(args))
