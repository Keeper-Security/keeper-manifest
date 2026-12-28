"""Refusal-policy CLI command."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import click
from rich.console import Console

from keeper_manifest.core import redact
from keeper_manifest.core.refusal import (
    DEFAULT_PREDICATES,
    RefusalRunner,
    refuse_missing_class,
)
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    positive_int_env,
    read_yaml_file_limited,
)

_DEFAULT_MAX_REFUSAL_MANIFEST_BYTES = 20 * 1024 * 1024
_DEFAULT_MAX_REFUSAL_MANIFEST_DEPTH = 64

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_SCHEMA = 2


@click.command("refusal")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--max-age-days", default=90, show_default=True, help="Max allowed credential age in days."
)
@click.option(
    "--require-class", is_flag=True, default=False, help="Require secret_class on all resources."
)
@click.option("--json", "emit_json", is_flag=True, default=False)
@click.option("--exit-zero", is_flag=True, default=False, help="Always exit 0 (CI report mode).")
def refusal_check(
    path: str,
    max_age_days: int,
    require_class: bool,
    emit_json: bool,
    exit_zero: bool,
) -> None:
    """Run refusal policy checks on a manifest."""
    try:
        max_bytes = positive_int_env(
            "KEEPER_MANIFEST_REFUSAL_MAX_MANIFEST_BYTES",
            _DEFAULT_MAX_REFUSAL_MANIFEST_BYTES,
        )
        max_depth = positive_int_env(
            "KEEPER_MANIFEST_REFUSAL_MAX_MANIFEST_DEPTH",
            _DEFAULT_MAX_REFUSAL_MANIFEST_DEPTH,
        )
        doc = (
            read_yaml_file_limited(
                Path(path),
                max_bytes=max_bytes,
                max_depth=max_depth,
                label=path,
                byte_limit_name="KEEPER_MANIFEST_REFUSAL_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_REFUSAL_MAX_MANIFEST_DEPTH",
            )
            or {}
        )
    except ResourceLimitError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"manifest YAML parse failed: {redact(str(exc))}")
        sys.exit(EXIT_SCHEMA)
    if not isinstance(doc, dict):
        click.echo("manifest must parse to a mapping", err=True)
        sys.exit(EXIT_GENERIC)

    predicates = list(DEFAULT_PREDICATES)
    if refuse_missing_class not in predicates:
        predicates.append(refuse_missing_class)

    runner = RefusalRunner(
        predicates,
        max_age_days=max_age_days,
        required=require_class,
    )
    violations = runner.check(doc)

    if emit_json:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_terminal_raw(json.dumps([dataclasses.asdict(v) for v in violations]))
        if exit_zero:
            sys.exit(EXIT_OK)
        has_error = any(v.severity == "error" for v in violations)
        has_warning = any(v.severity == "warning" for v in violations)
        if has_error:
            sys.exit(EXIT_SCHEMA)
        if has_warning:
            sys.exit(EXIT_GENERIC)
        sys.exit(EXIT_OK)

    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    console = Console()
    if not violations:
        km_output.emit_rich_line("No refusal violations", style="green", console=console)
        sys.exit(EXIT_OK)

    rows = [[v.severity, v.uid_ref, v.predicate, v.reason] for v in violations]
    km_output.emit_rich_table(
        None,
        ["Severity", "uid_ref", "Predicate", "Reason"],
        rows,
        console=console,
        show_header=True,
        header_style="bold",
    )

    if exit_zero:
        sys.exit(EXIT_OK)

    has_error = any(v.severity == "error" for v in violations)
    has_warning = any(v.severity == "warning" for v in violations)
    if has_error:
        sys.exit(EXIT_SCHEMA)
    if has_warning:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
