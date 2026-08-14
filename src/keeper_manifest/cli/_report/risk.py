"""`risk-report` Commander wrapper."""

from __future__ import annotations

from typing import Any

import keeper_manifest.cli._report.runner as keeper_runner
from keeper_manifest.cli._report.common import (
    build_envelope,
    parse_report_json_array,
    prepare_report_rows,
)


def run_risk_report(
    *,
    description: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Run ``keeper risk-management security-benchmarks-get --format json``."""
    argv = ["risk-management", "security-benchmarks-get", "--format", "json"]
    if description:
        argv.append("--description")
    raw = keeper_runner.run_keeper_batch(
        argv, keeper_bin=keeper_bin, config_file=config_file, password=password
    )
    rows = parse_report_json_array(raw, command="risk-management security-benchmarks-get")
    sanitized_rows = prepare_report_rows(
        rows,
        sanitize_uids=sanitize_uids,
        quiet=quiet,
        fingerprint_keys=(),
    )
    return build_envelope(
        command="risk-report",
        rows=sanitized_rows,
        meta={
            "source": "risk-management security-benchmarks-get",
            "description": description,
            "quiet": quiet,
            "sanitize_uids": sanitize_uids,
        },
    )
