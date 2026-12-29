"""`keeper-manifest audit` forensic helpers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from keeper_manifest._obs import get_logger, log_event
from keeper_manifest.cli.audit_chain import AuditChainCorrupt, AuditExplainResult, explain_audit_log
from keeper_manifest.core.boundaries import output as km_output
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
    km_output.emit_rich_line(f"audit.log: {result.path}", console=console, soft_wrap=True)
    rows: list[list[Any]] = []
    for entry in result.entries:
        status = "ok" if entry.ok else "FAIL"
        context = str(redact(entry.error or entry.raw_context))
        rows.append(
            [
                entry.line_no,
                status,
                entry.operation,
                _short(entry.prev_hash),
                _short(entry.signature),
                _short(entry.line_hash),
                context,
            ]
        )

    km_output.emit_rich_table(
        "audit.log SHA256 chain",
        ["Line", "Status", "Operation", "Prev", "Signature", "Line hash", "Context"],
        rows,
        console=console,
    )
    if result.failures:
        console.print("failures:")
        for failure in result.failures:
            km_output.emit_rich_line(
                f"  line {failure.line_no}: {redact(failure.error or '')}",
                console=console,
            )


def _print_summary(console: Console, result: AuditExplainResult) -> None:

    started, finished = result.time_span
    rows: list[list[object]] = [
        ["entries", len(result.entries)],
        ["failures", len(result.failures)],
        ["time_start", started or "-"],
        ["time_end", finished or "-"],
        [
            "operations",
            ", ".join(f"{name}={count}" for name, count in sorted(result.operation_counts.items()))
            or "-",
        ],
        [
            "suspicious_patterns",
            "; ".join(result.suspicious_patterns) if result.suspicious_patterns else "-",
        ],
    ]
    km_output.emit_rich_table("audit.log summary", ["Metric", "Value"], rows, console=console)


def _render_audit_explain_result(
    console: Console, result: AuditExplainResult, *, summary: bool
) -> int:

    _print_chain(console, result)
    if summary:
        _print_summary(console, result)

    if result.failures:
        km_output.emit_rich_segments(
            [("audit chain corrupt: ", "red"), (f"{len(result.failures)} failure(s)", None)],
            console=console,
        )
        return EXIT_CAPABILITY

    console.print("[green]audit.log: hash chain consistent[/] (not cryptographically signed)")
    return EXIT_OK


def _set_provider_override(
    ctx: click.Context,
    _param: click.Parameter,
    value: str | None,
) -> None:
    if value is not None:
        ctx.ensure_object(dict)
        ctx.obj["provider"] = value


@click.group("audit")
@click.option(
    "--provider",
    "provider_override",
    type=click.Choice(["mock", "commander", "service"]),
    default=None,
    expose_value=False,
    callback=_set_provider_override,
    help="Override the configured provider",
)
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
        km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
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

    table_rows = [[row["family"], row["method"], row["status"], row["source_file"]] for row in rows]
    km_output.emit_rich_table(
        "discover_* method gap report",
        ["Family", "Method", "Status", "Source"],
        table_rows,
        console=console,
    )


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
        km_output.emit_rich_line(
            f"{len(gap_rows)} method(s) are stubs or not-implemented "
            "(upstream-gap families with no live Commander readback).",
            style="yellow",
            console=err_console,
        )
        log_event(
            _LOG,
            "cli.audit_capability_gap.complete",
            total=len(all_rows),
            gaps=len(gap_rows),
        )
        sys.exit(EXIT_CAPABILITY)

    km_output.emit_rich_line(
        f"{len(all_rows)} discover method(s) - all live.",
        style="green",
        console=err_console,
    )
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
    "--provider",
    "provider_override",
    type=click.Choice(["mock", "commander", "service"]),
    default=None,
    help="Override the configured provider",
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
    provider_override: str | None = None,
) -> None:
    """Audit Non-Human Identities (NHIs) for exact counts, tier compliance, and license optimization."""
    import os  # noqa: PLC0415

    from keeper_manifest.auth._config_probe import resolve_commander_config_env  # noqa: PLC0415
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

    ctx.ensure_object(dict)
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    provider_mode = (ctx.obj or {}).get("provider", "mock")
    provider_inst: Any | None = None
    if provider_mode in {"commander", "service"}:
        try:
            provider_inst = _make_provider_from_ctx(ctx)
        except Exception:
            provider_inst = None
    elif provider_mode == "mock" and not manifest_paths:
        provider_inst = KsmMockProvider("nhi-audit")
        if not (as_json or fmt == "json"):
            km_output.emit_err(
                "note: running with --provider mock (empty in-memory tenant); "
                "pass --provider commander to audit your live Keeper tenant."
            )

    try:
        payload = run_nhi_audit_report(
            provider=provider_inst,
            manifest_paths=manifest_paths,
            tier_limit=tier_limit,
            created=created,
            sanitize_uids=sanitize_uids,
            quiet=quiet,
            keeper_bin=keeper_bin,
            config_file=resolve_commander_config_env(),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        km_output.emit_err(str(exc))
        sys.exit(EXIT_CAPABILITY)

    try:
        if as_json or fmt == "json":
            # serialize_report_payload already ran secret_leak_check and preserves schema.
            km_output.emit_json_text(serialize_report_payload(payload), redact_secrets=False)
        else:
            km_output.emit_terminal_raw(
                enforce_report_output_safety(render_nhi_audit_table(payload))
            )
    except ReportOutputLeakError as exc:
        km_output.emit_err(f"report refused: output failed leak check: {exc.warnings!r}")
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
