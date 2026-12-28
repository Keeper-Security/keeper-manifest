"""Legacy migration rehearsal report shim API."""

from __future__ import annotations

from pathlib import Path

from keeper_manifest.shim._runtime import (
    _as_path,
    _capture_direct,
    _run_click_command,
    _validate_shim_arg,
)
from keeper_manifest.shim._types import ShimCommandResult


def rehearse_report(
    run_dir: str | Path,
    *,
    output: str | Path | None = None,
    dry_run: bool = False,
    verbose: bool = False,
    output_format: str = "text",
) -> ShimCommandResult:
    """Emit the legacy migration rehearsal drift report."""

    from keeper_manifest.cli.cmd_rehearse_report import rehearse_report_cmd

    run_dir_path = _as_path(run_dir)
    safe_run_dir = _validate_shim_arg(str(run_dir_path), label="rehearse-report run_dir")
    safe_format = _validate_shim_arg(output_format, label="rehearse-report output_format")
    args = ["rehearse-report", safe_run_dir, "--format", safe_format]
    if output is not None:
        args.extend(["--output", _validate_shim_arg(str(output), label="rehearse-report output")])
    if dry_run:
        args.append("--dry-run")
    if verbose:
        args.append("--verbose")
    return _capture_direct(
        args,
        lambda: _run_click_command(
            rehearse_report_cmd, args[1:], "keeper-manifest rehearse-report"
        ),
    )
