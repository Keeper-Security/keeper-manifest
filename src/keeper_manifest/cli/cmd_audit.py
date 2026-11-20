"""`keeper-manifest audit` forensic helpers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from keeper_manifest._obs import get_logger, log_event
from keeper_manifest.cli.audit_chain import AuditChainCorrupt, AuditExplainResult, explain_audit_log
from keeper_manifest.core.redact import redact

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_CAPABILITY = 5
_LOG = get_logger(__name__)

_STATUS_STYLE: dict[str, str] = {
    "live": "green",
    "stub": "yellow",
    "not-implemented": "red",
    "unknown": "dim",
}


def _short(value: str, *, length: int = 12) -> str:
    if not value:
        return "-"
    return value[:length]


def _print_chain(console: Console, result: AuditExplainResult) -> None:
    # Print the resolved path on its own un-wrapped line: a Rich table title is
    # cropped to table width, which can swallow the run-dir resolution detail
    # (e.g. records_export/) on long temp paths.
    console.print(f"audit.log: {result.path}", soft_wrap=True)
    table = Table(title="audit.log SHA256 chain")
    table.add_column("Line", justify="right")
    table.add_column("Status")
    table.add_column("Operation")
    table.add_column("Prev")
    table.add_column("Signature")
    table.add_column("Line hash")
    table.add_column("Context")

    for entry in result.entries:
        status = "[green]ok[/]" if entry.ok else "[red]FAIL[/]"
        context = str(redact(entry.error or entry.raw_context))
        table.add_row(
            str(entry.line_no),
            status,
            entry.operation,
            _short(entry.prev_hash),
            _short(entry.signature),
            _short(entry.line_hash),
            context,
        )

    console.print(table)
    if result.failures:
        console.print("failures:")
        for failure in result.failures:
            console.print(f"  line {failure.line_no}: {redact(failure.error or '')}")


def _print_summary(console: Console, result: AuditExplainResult) -> None:
    summary = Table(title="audit.log summary")
    summary.add_column("Metric")
    summary.add_column("Value")

    started, finished = result.time_span
    summary.add_row("entries", str(len(result.entries)))
    summary.add_row("failures", str(len(result.failures)))
    summary.add_row("time_start", started or "-")
    summary.add_row("time_end", finished or "-")
    summary.add_row(
        "operations",
        ", ".join(f"{name}={count}" for name, count in sorted(result.operation_counts.items()))
        or "-",
    )
    summary.add_row(
        "suspicious_patterns",
        "; ".join(result.suspicious_patterns) if result.suspicious_patterns else "-",
    )
    console.print(summary)


def _render_audit_explain_result(
    console: Console, result: AuditExplainResult, *, summary: bool
) -> int:
    _print_chain(console, result)
    if summary:
        _print_summary(console, result)

    if result.failures:
        console.print(f"[red]audit chain corrupt:[/] {len(result.failures)} failure(s)")
        return EXIT_CAPABILITY

    console.print("[green]audit.log: hash chain consistent[/] (not cryptographically signed)")
    return EXIT_OK


@click.group("audit")
def audit_cmd() -> None:
    """Audit log inspection and forensics helpers."""


@audit_cmd.command("explain")
@click.argument("audit_log", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--summary", is_flag=True, default=False, help="Print operation counts and span.")
def audit_explain_cmd(audit_log: Path, summary: bool) -> None:
    """Explain a legacy migration audit.log SHA256 chain line by line."""

    console = Console()
    log_event(_LOG, "cli.audit_explain.start", audit_log=str(audit_log), summary=summary)
    try:
        result = explain_audit_log(audit_log)
    except AuditChainCorrupt as exc:
        console.print(f"[red]error:[/] {exc}")
        sys.exit(EXIT_GENERIC)

    exit_code = _render_audit_explain_result(console, result, summary=summary)
    log_event(
        _LOG,
        "cli.audit_explain.complete",
        audit_log=str(audit_log),
        failures=len(result.failures),
        exit_code=exit_code,
    )
    sys.exit(exit_code)


def _render_discover_gap_table(console: Console, rows: list[dict[str, Any]]) -> None:
    table = Table(title="discover_* method gap report")
    table.add_column("Family")
    table.add_column("Method")
    table.add_column("Status")
    table.add_column("Source")

    for row in rows:
        status = row["status"]
        style = _STATUS_STYLE.get(status, "")
        status_cell = f"[{style}]{status}[/]" if style else status
        table.add_row(
            row["family"],
            row["method"],
            status_cell,
            row["source_file"],
        )

    console.print(table)


@audit_cmd.command("capability-gap")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--only-gaps",
    is_flag=True,
    default=False,
    help="Print only stub and not-implemented rows.",
)
def audit_capability_gap_cmd(fmt: str, only_gaps: bool) -> None:
    """List discover_* methods classified as stub, live, or not-implemented.

    Stubs return {} without making any Commander call; these correspond to
    upstream-gap families where readback is not yet wired. Live methods make
    real Commander calls. Not-implemented methods raise NotImplementedError.

    Exit codes:
      0  all methods live (no gaps)
      5  one or more stub/not-implemented methods found
    """
    from keeper_manifest.core.discover_gap import build_discover_gap_report  # noqa: PLC0415

    console = Console()
    err_console = Console(stderr=True)
    log_event(_LOG, "cli.audit_capability_gap.start")

    all_rows = build_discover_gap_report()
    display_rows = (
        [r for r in all_rows if r["status"] in ("stub", "not-implemented")]
        if only_gaps
        else all_rows
    )
    gap_rows = [r for r in all_rows if r["status"] in ("stub", "not-implemented")]

    if fmt == "json":
        console.print_json(json.dumps(display_rows, indent=2, sort_keys=True))
    else:
        _render_discover_gap_table(console, display_rows)

    if gap_rows:
        err_console.print(
            f"\n[yellow]{len(gap_rows)} method(s) are stubs or not-implemented "
            f"(upstream-gap families with no live Commander readback).[/]"
        )
        log_event(
            _LOG,
            "cli.audit_capability_gap.complete",
            total=len(all_rows),
            gaps=len(gap_rows),
        )
        sys.exit(EXIT_CAPABILITY)

    err_console.print(f"[green]{len(all_rows)} discover method(s) - all live.[/]")
    log_event(
        _LOG,
        "cli.audit_capability_gap.complete",
        total=len(all_rows),
        gaps=0,
    )
    sys.exit(EXIT_OK)


@audit_cmd.command("nhi")
@click.option(
    "--manifest",
    "manifest_paths",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Declarative manifest(s) to include in NHI audit (repeatable).",
)
@click.option(
    "--tier-limit",
    "tier_limit",
    type=click.IntRange(min=1),
    default=None,
    help="Target NHI license/tier limit.",
)
@click.option(
    "--created",
    default="year_to_date",
    show_default=True,
    help="Commander nhi-report date window (today, last_30_days, year_to_date, etc.).",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["table", "json"]),
    default="table",
    show_default=True,
    help="Output format.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON envelope (compatibility flag).")
@click.option("--quiet", is_flag=True, help="Fingerprint nhi_id values in output.")
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in string fields (live-transcript mode).",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH).",
)
@click.pass_context
def audit_nhi_cmd(
    ctx: click.Context,
    manifest_paths: tuple[Path, ...],
    tier_limit: int | None,
    created: str,
    fmt: str,
    as_json: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Audit Non-Human Identities (NHIs) for exact counts, tier compliance, and license optimization."""
    import os  # noqa: PLC0415

    from keeper_manifest.cli._report.common import (
        ReportOutputLeakError,
        enforce_report_output_safety,
        serialize_report_payload,
    )
    from keeper_manifest.cli._report.nhi_audit import (
        render_nhi_audit_table,
        run_nhi_audit_report,
    )
    from keeper_manifest.cli.cmd_report import (
        EXIT_CAPABILITY,
        EXIT_GENERIC,
        KsmMockProvider,
        _make_provider_from_ctx,
    )
    from keeper_manifest.core.errors import CapabilityError

    provider_mode = (ctx.obj or {}).get("provider", "mock")
    provider_inst: Any | None = None
    if provider_mode in {"commander", "service"}:
        try:
            provider_inst = _make_provider_from_ctx(ctx)
        except Exception:
            provider_inst = None
    elif provider_mode == "mock" and not manifest_paths:
        provider_inst = KsmMockProvider("nhi-audit")

    try:
        payload = run_nhi_audit_report(
            provider=provider_inst,
            manifest_paths=manifest_paths,
            tier_limit=tier_limit,
            created=created,
            sanitize_uids=sanitize_uids,
            quiet=quiet,
            keeper_bin=keeper_bin,
            config_file=os.environ.get("KEEPER_CONFIG"),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        click.echo(str(exc), err=True)
        sys.exit(EXIT_CAPABILITY)

    try:
        if as_json or fmt == "json":
            click.echo(serialize_report_payload(payload))
        else:
            click.echo(enforce_report_output_safety(render_nhi_audit_table(payload)))
    except ReportOutputLeakError as exc:
        click.echo(f"report refused: output failed leak check: {exc.warnings!r}", err=True)
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
