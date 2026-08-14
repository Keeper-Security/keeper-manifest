"""Refusal-policy CLI command."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import click
import yaml
from rich.console import Console
from rich.table import Table

from keeper_manifest.core import redact
from keeper_manifest.core.refusal import (
    DEFAULT_PREDICATES,
    RefusalRunner,
    refuse_missing_class,
)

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
    raw = Path(path).read_text(encoding="utf-8")
    try:
        doc = yaml.safe_load(raw) or {}
    except yaml.YAMLError as exc:
        click.echo(f"manifest YAML parse failed: {redact(str(exc))}", err=True)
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
        click.echo(json.dumps([dataclasses.asdict(v) for v in violations]))
        if exit_zero:
            sys.exit(EXIT_OK)
        has_error = any(v.severity == "error" for v in violations)
        has_warning = any(v.severity == "warning" for v in violations)
        if has_error:
            sys.exit(EXIT_SCHEMA)
        if has_warning:
            sys.exit(EXIT_GENERIC)
        sys.exit(EXIT_OK)

    console = Console()
    if not violations:
        console.print("[green]No refusal violations[/green]")
        sys.exit(EXIT_OK)

    table = Table(show_header=True, header_style="bold")
    table.add_column("Severity")
    table.add_column("uid_ref")
    table.add_column("Predicate")
    table.add_column("Reason")

    severity_color = {"error": "red", "warning": "yellow", "info": "blue"}
    for violation in violations:
        color = severity_color.get(violation.severity, "white")
        table.add_row(
            f"[{color}]{violation.severity}[/{color}]",
            violation.uid_ref,
            violation.predicate,
            violation.reason,
        )
    console.print(table)

    if exit_zero:
        sys.exit(EXIT_OK)

    has_error = any(v.severity == "error" for v in violations)
    has_warning = any(v.severity == "warning" for v in violations)
    if has_error:
        sys.exit(EXIT_SCHEMA)
    if has_warning:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
