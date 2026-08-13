"""Legacy migration rehearsal report shim API."""

from __future__ import annotations

from pathlib import Path

from keeper_manifest.shim._runtime import _as_path, _capture_direct, _run_click_command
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
    output_value = "" if output is None else str(output)
    args = ["rehearse-report", str(run_dir_path), "--format", output_format]
    if output is not None:
        args.extend(["--output", output_value])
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
