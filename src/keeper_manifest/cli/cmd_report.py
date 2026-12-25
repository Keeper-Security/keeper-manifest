"""Report CLI command group for keeper-manifest."""

from __future__ import annotations

import importlib
import json
import os
import stat
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.path_guard import is_symlink_or_junction, is_windows_unsafe_path_name
from keeper_manifest.core.safe_text import safe_text

cli_main = importlib.import_module("keeper_manifest.cli.main")
CapabilityError = cli_main.CapabilityError
EXIT_CAPABILITY = cli_main.EXIT_CAPABILITY
EXIT_GENERIC = cli_main.EXIT_GENERIC
EXIT_OK = cli_main.EXIT_OK
redact = cli_main.redact


def CommanderCliProvider(*args: Any, **kwargs: Any) -> Any:
    return cli_main.CommanderCliProvider(*args, **kwargs)


def KsmMockProvider(*args: Any, **kwargs: Any) -> Any:
    return cli_main.KsmMockProvider(*args, **kwargs)


_REPORT_HELP = """Run read-only Commander reports; prints redacted JSON to stdout.

\b
Available reports:
  password-report             Weak-password rows from Commander password-report.
  compliance-report           Enterprise compliance table with graceful empty-cache handling.
  risk-report                 Enterprise risk-management security benchmark rows.
  security-audit-report       Enterprise security-audit summary.
  vault-health                Vault posture findings from list + list-sf metadata.
  ksm-usage                   KSM app/share usage summary.
  team-roles                  Enterprise team → roles → managed-node permission matrix (enterprise-info).
  team-report                 Enterprise team rows from enterprise-info.
  role-report                 Per-role enforcement, members, and scoped nodes (enterprise-info + enterprise-role).
  personal-shared-candidates  Personal-vault records exhibiting shared-secret behaviour (promotion candidates).
  nhi-audit                   Unified NHI inventory, tier compliance, and license optimization (PAM + KSM + AI/MCP + SCIM).
  msp-license                 MSP managed-company seat allocation and license summary (msp-info).
"""

_DEFAULT_SANITIZE_UIDS_HELP = (
    "Fingerprint UID-like substrings in all string fields (live-transcript mode)"
)


def _common_report_options(
    quiet_help: str,
    *,
    sanitize_uids_help: str = _DEFAULT_SANITIZE_UIDS_HELP,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Attach the shared ``--quiet``, ``--sanitize-uids``, and ``--keeper-bin`` options."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        for opt in reversed(
            (
                click.option("--quiet", is_flag=True, help=quiet_help),
                click.option("--sanitize-uids", is_flag=True, help=sanitize_uids_help),
                click.option(
                    "--keeper-bin",
                    default=None,
                    envvar="KEEPER_BIN",
                    help="Path to keeper CLI (default: keeper on PATH)",
                ),
            )
        ):
            func = opt(func)
        return func

    return decorator


def _json_compat_option(
    help_text: str,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Attach a no-op ``--json`` compatibility flag without forwarding an unused parameter."""
    return click.option("--json", is_flag=True, expose_value=False, help=help_text)


def _emit_report_json(payload: dict[str, Any]) -> None:
    """Print report envelope; exit 1 if ``secret_leak_check`` flags output."""
    from keeper_manifest.cli._report.common import (
        ReportOutputLeakError,
        serialize_report_payload,
    )

    try:
        click.echo(serialize_report_payload(payload))
    except ReportOutputLeakError as exc:
        click.echo(f"report refused: output failed leak check: {exc.warnings!r}", err=True)
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)


def _emit_report_error(exc: BaseException) -> None:
    """Print report errors without exposing secret-bearing exception text."""
    click.echo(f"report error: {redact(str(exc))}", err=True)


def _run_commander_report(
    runner: Callable[..., dict[str, Any]],
    /,
    **kwargs: Any,
) -> dict[str, Any]:
    """Execute a Commander-backed report runner with standard auth env and error handling."""
    try:
        return runner(
            **kwargs,
            config_file=os.environ.get("KEEPER_CONFIG"),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)


def _run_and_emit_json_report(
    runner: Callable[..., dict[str, Any]],
    /,
    **kwargs: Any,
) -> None:
    """Execute a Commander-backed report runner and emit its redacted JSON envelope."""
    payload = _run_commander_report(runner, **kwargs)
    _emit_report_json(payload)


@click.group("report", help=_REPORT_HELP)
def report_cli() -> None:
    """Run read-only Commander reports."""


@report_cli.command("password-report")
@click.option(
    "--policy",
    default="12,2,2,2,0",
    show_default=True,
    help="Password policy Length,Lower,Upper,Digits,Special (Commander format)",
)
@click.option(
    "--folder",
    default=None,
    help="Optional folder path or UID to scope the report",
)
@click.option("-v", "--verbose", is_flag=True, help="Verbose Commander columns")
@_common_report_options("Fingerprint record_uid values instead of printing raw UIDs")
def report_password_report(
    policy: str,
    folder: str | None,
    verbose: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Weak-password rows from Commander ``password-report`` (JSON envelope)."""
    from keeper_manifest.cli._report.password import run_password_report

    _run_and_emit_json_report(
        run_password_report,
        policy=policy,
        folder=folder,
        verbose=verbose,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("compliance-report")
@click.option("--node", default=None, help="Node ID or name (Commander --node)")
@click.option("--username", multiple=True, help="Filter by username (repeatable)")
@click.option("--team", multiple=True, help="Filter by team name or UID (repeatable)")
@click.option("--rebuild", is_flag=True, help="Rebuild local compliance cache from source")
@click.option("--no-cache", is_flag=True, help="Remove local compliance cache after report")
@click.option(
    "--no-fail-on-empty/--fail-on-empty",
    default=True,
    show_default=True,
    help="Exit 0 with a warning envelope when the no-rebuild compliance cache is empty",
)
@_common_report_options("Fingerprint record_uid values in JSON output")
def report_compliance_report(
    node: str | None,
    username: tuple[str, ...],
    team: tuple[str, ...],
    rebuild: bool,
    no_cache: bool,
    no_fail_on_empty: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Default enterprise compliance table via ``keeper compliance report``."""
    from keeper_manifest.cli._report.compliance import (
        COMPLIANCE_CACHE_EMPTY_WARNING,
        run_compliance_report,
    )

    payload = _run_commander_report(
        run_compliance_report,
        node=node,
        username=username,
        team=team,
        rebuild=rebuild,
        no_cache=no_cache,
        no_fail_on_empty=no_fail_on_empty,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )
    if payload.get("warning") == "cache_empty":
        click.echo(COMPLIANCE_CACHE_EMPTY_WARNING, err=True)
    _emit_report_json(payload)


@report_cli.command("security-audit-report")
@click.option("--node", multiple=True, help="Node name or UID filter (repeatable)")
@click.option(
    "--record-details",
    is_flag=True,
    help="Per-record password strength rows (when incremental data exists)",
)
@click.option("--breachwatch", is_flag=True, help="Include BreachWatch columns when licensed")
@click.option(
    "--score-type",
    type=click.Choice(["default", "strong_passwords"]),
    default="default",
    show_default=True,
)
@click.option(
    "-f",
    "--force",
    is_flag=True,
    help="Skip confirmation prompts (Commander non-interactive)",
)
@_common_report_options("Fingerprint record_uid when using --record-details")
def report_security_audit_report(
    node: tuple[str, ...],
    record_details: bool,
    breachwatch: bool,
    score_type: str,
    force: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise security audit summary via ``keeper security-audit report``."""
    from keeper_manifest.cli._report.security_audit import run_security_audit_report

    _run_and_emit_json_report(
        run_security_audit_report,
        nodes=node,
        record_details=record_details,
        breachwatch=breachwatch,
        score_type=score_type,
        force=force,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("risk-report")
@click.option(
    "--description",
    is_flag=True,
    help="Include Commander benchmark descriptions when available",
)
@_common_report_options("Keep output in quiet report mode")
def report_risk_report(
    description: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise risk benchmark rows via ``keeper risk-management``."""
    from keeper_manifest.cli._report.risk import run_risk_report

    _run_and_emit_json_report(
        run_risk_report,
        description=description,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("vault-health")
@_json_compat_option("Emit JSON (default; compatibility flag)")
@click.option(
    "--shared-threshold",
    "--shared-user-threshold",
    "shared_threshold",
    type=click.IntRange(min=0),
    default=10,
    show_default=True,
    help="Flag records shared to more than this many users",
)
@click.option(
    "--stale-days",
    type=click.IntRange(min=1),
    default=90,
    show_default=True,
    help="Flag records not modified for more than this many days",
)
@_common_report_options("Fingerprint record_uid values in JSON output")
def report_vault_health(
    shared_threshold: int,
    stale_days: int,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Summarize vault counts, shared folders, orphans, and password posture via ``list`` + ``list-sf`` JSON."""
    from keeper_manifest.cli._report.vault_health import run_vault_health_report

    _run_and_emit_json_report(
        run_vault_health_report,
        shared_threshold=shared_threshold,
        stale_days=stale_days,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("team-report")
@_json_compat_option("Emit JSON envelope (default; CLI parity)")
@click.option(
    "--node", default=None, help="Limit enterprise + compliance reports to this node (name or UID)"
)
@click.option("--team", multiple=True, help="Limit to team UID or name (repeatable)")
@_common_report_options("Fingerprint team_uid values instead of printing raw UIDs")
def report_team_report(
    node: str | None,
    team: tuple[str, ...],
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Per-team members, role names, and shared-folder rows (enterprise + compliance)."""
    from keeper_manifest.cli._report.team_report_cmd import run_team_report

    _run_and_emit_json_report(
        run_team_report,
        node=node,
        teams=team,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("team-roles")
@click.option("--node", default=None, help="Node ID or name (Commander --node)")
@_json_compat_option("Emit JSON (default; kept for compatibility)")
@_common_report_options("Fingerprint team_uid / role_id values instead of raw identifiers")
def report_team_roles(
    node: str | None,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise team → roles → permission matrix from ``keeper enterprise-info``."""
    from keeper_manifest.cli._report.team_roles import run_team_roles_report

    _run_and_emit_json_report(
        run_team_roles_report,
        node=node,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("ksm-usage")
@click.option("--json", "as_json", is_flag=True, help="Emit KSM usage as JSON")
@_common_report_options(
    "Fingerprint app_uid values in JSON output; suppress table when --json is set",
    sanitize_uids_help="Fingerprint UID-like substrings in output",
)
@click.pass_context
def report_ksm_usage(
    ctx: click.Context,
    as_json: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """KSM app/share usage summary."""
    from keeper_manifest.cli._report.ksm_usage import (
        render_ksm_usage_table,
        run_ksm_usage_report,
    )

    try:
        if ctx.obj.get("provider") == "mock":
            provider = ctx.obj.get("_ksm_report_provider_instance")
            if provider is None:
                provider = KsmMockProvider("ksm-usage")
                ctx.obj["_ksm_report_provider_instance"] = provider
            payload = run_ksm_usage_report(
                provider=provider, sanitize_uids=sanitize_uids, quiet=quiet
            )
        elif ctx.obj.get("provider") == "commander":
            payload = run_ksm_usage_report(
                sanitize_uids=sanitize_uids,
                quiet=quiet,
                keeper_bin=keeper_bin,
                config_file=os.environ.get("KEEPER_CONFIG"),
                password=os.environ.get("KEEPER_PASSWORD"),
            )
        else:
            raise CapabilityError(
                reason="keeper-manifest report ksm-usage supports --provider mock or --provider commander",
                next_action="rerun with --provider mock for offline coverage",
            )
    except CapabilityError as exc:
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: report CLI error boundary
        source = "Commander" if ctx.obj.get("provider") == "commander" else "KSM usage"
        click.echo(f"report error: unexpected {source} error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_GENERIC)

    if as_json:
        _emit_report_json(payload)
    if not quiet:
        click.echo(render_ksm_usage_table(payload))
    sys.exit(EXIT_OK)


@report_cli.command("role-report")
@_json_compat_option("Emit JSON envelope (default; kept for parity)")
@click.option(
    "--node",
    default=None,
    help="Limit ``enterprise-info -r`` results to subtree of this node (name or ID)",
)
@click.option(
    "--role",
    "role_filter",
    default=None,
    help="Only include roles matching this Role ID or name (case-insensitive)",
)
@_common_report_options("Fingerprint role identifiers in nested structures (role/member IDs)")
def report_role_report(
    role_filter: str | None,
    node: str | None,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise role summary via ``enterprise-info -r`` + ``enterprise-role --format json``."""
    from keeper_manifest.cli._report.role_report import run_role_report

    _run_and_emit_json_report(
        run_role_report,
        node=node,
        role=role_filter,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )


@report_cli.command("personal-shared-candidates")
@click.option(
    "--days",
    type=click.IntRange(min=1),
    default=30,
    show_default=True,
    help="Audit-log lookback window in days for multi-user-access signal",
)
@click.option(
    "--min-score",
    type=click.FloatRange(min=0.0, max=4.0),
    default=2.0,
    show_default=True,
    help="Minimum combined signal score (0.0-4.0) to include a record",
)
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON envelope")
@click.option("--csv", "as_csv", is_flag=True, help="Emit CSV for spreadsheet handoff")
@click.option(
    "--output",
    "output_path",
    default=None,
    type=click.Path(writable=True),
    help="Write output to this file path instead of stdout",
)
@_common_report_options("Fingerprint record_uid values instead of printing raw UIDs")
def report_personal_shared_candidates(
    days: int,
    min_score: float,
    as_json: bool,
    as_csv: bool,
    output_path: str | None,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Detect personal-vault records exhibiting shared-secret behaviour.

    Scores each record by up to four signals (multi-user access, shared-asset
    naming, personal-root placement, unprotected rotation target).  Records
    with a combined score ≥ ``--min-score`` are reported as promotion
    candidates.

    Output modes: Rich table (default), ``--json`` for machine-readable
    envelope, ``--csv`` for spreadsheet handoff.  Add ``--output PATH`` to
    write the result to a file instead of stdout.
    """
    from keeper_manifest.cli._report.common import (
        ReportOutputLeakError,
        enforce_report_output_safety,
        serialize_report_payload,
    )
    from keeper_manifest.cli._report.personal_shared import (
        render_csv,
        render_table,
        run_personal_shared_candidates,
    )

    payload = _run_commander_report(
        run_personal_shared_candidates,
        days=days,
        min_score=min_score,
        quiet=quiet,
        sanitize_uids=sanitize_uids,
        keeper_bin=keeper_bin,
    )

    rows: list[Any] = payload.get("rows", [])

    try:
        if as_json:
            text = serialize_report_payload(payload)
        elif as_csv:
            text = enforce_report_output_safety(render_csv(rows))
        else:
            text = enforce_report_output_safety(render_table(rows, min_score=min_score))
    except ReportOutputLeakError as exc:
        click.echo(f"report refused: output failed leak check: {exc.warnings!r}", err=True)
        sys.exit(EXIT_GENERIC)
    except CapabilityError as exc:
        click.echo(f"report refused: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)

    _write_or_echo(text, output_path)


# ---------------------------------------------------------------------------
# Y₃.1 - report external-roles
# ---------------------------------------------------------------------------


def _make_provider_from_ctx(ctx: click.Context) -> Any:
    """Create a bare provider (no manifest context) for lightweight report commands.

    Reads ``ctx.obj["provider"]`` and ``ctx.obj["folder_uid"]`` to construct
    the right provider instance. Used by ``report external-roles`` which needs
    a Commander session but no manifest file.
    """
    provider_name = ctx.obj.get("provider", "mock")
    folder_uid = ctx.obj.get("folder_uid")
    if provider_name == "commander":
        return CommanderCliProvider(
            folder_uid=folder_uid or os.environ.get("KEEPER_DECLARATIVE_FOLDER"),
            manifest_source=None,
        )
    if provider_name == "service":
        from keeper_manifest.providers.commander_service import (
            CommanderServiceProvider,
        )

        return CommanderServiceProvider(
            base_url=os.environ.get("KEEPER_SERVICE_URL", "http://localhost:4020"),
            api_key=os.environ.get("KEEPER_SERVICE_API_KEY"),
            timeout=int(os.environ.get("KEEPER_SERVICE_TIMEOUT", "300")),
            manifest_source=None,
        )
    from keeper_manifest.providers.mock import MockProvider

    return MockProvider()


def _render_external_roles_table(target_mc: str, roles: list[Any]) -> str:
    """Format external-roles discovery output as a plain-text table."""
    safe_mc = safe_text(target_mc, mode="plain")
    lines = [
        f"Target MC: {safe_mc} ({len(roles)} role(s))",
        f"{'ROLE_ID':<20} {'NAME':<32} {'NODE_ID':<20}",
        f"{'-' * 20} {'-' * 32} {'-' * 20}",
    ]
    for role in roles:
        if not isinstance(role, dict):
            continue
        role_id = safe_text(
            role.get("role_id") or role.get("enterprise_role_id") or role.get("id") or "",
            mode="plain",
        )
        name = safe_text(role.get("name") or role.get("displayname") or "", mode="plain")
        node_id = safe_text(role.get("node_id") or "", mode="plain")
        lines.append(f"{role_id:<20} {name:<32} {node_id:<20}")
    return "\n".join(lines)


@report_cli.command("external-roles")
@click.option(
    "--target-mc",
    "target_mc",
    required=True,
    help="MC name (case-insensitive) or numeric mc_enterprise_id",
)
@click.option(
    "--format",
    "output_format",
    default="json",
    type=click.Choice(["json", "table"]),
    show_default=True,
    help="Output format",
)
@click.option("--dry-run", is_flag=True, help="Skip Commander call; return empty roles list")
@click.pass_context
def report_external_roles(
    ctx: click.Context,
    target_mc: str,
    output_format: str,
    dry_run: bool,
) -> None:
    """Report roles available in a managed company's enterprise tenant.

    Calls ``discover_enterprise_for_target_mc()`` and filters to the
    ``roles`` block.  Output is JSON by default.

    Requires ``--provider commander`` for live results.  With ``--provider
    mock`` the seeded enterprise tree is used (test / dry-run convenience).
    """
    provider = cli_main._make_provider_from_ctx(ctx)
    if not hasattr(provider, "discover_enterprise_for_target_mc"):
        click.echo(
            f"provider {ctx.obj.get('provider', 'mock')!r} has no "
            "discover_enterprise_for_target_mc support; use --provider commander",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        tree = provider.discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)
    except CapabilityError as exc:
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)
    roles = tree.get("roles", []) if isinstance(tree, dict) else []
    if output_format == "table":
        click.echo(_render_external_roles_table(target_mc, roles))
        return
    result = {"target_mc": target_mc, "roles": roles, "count": len(roles)}
    click.echo(json.dumps(result, indent=2))


@report_cli.command("nhi-audit")
@click.option(
    "--manifest",
    "manifest_paths",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Declarative manifest(s) to include in NHI inventory and tier compliance audit (repeatable).",
)
@click.option(
    "--tier-limit",
    "tier_limit",
    type=click.IntRange(min=1),
    default=None,
    help="Target NHI license/tier limit (default: auto-inferred starter=25, standard=100, enterprise=500).",
)
@click.option(
    "--created",
    default="year_to_date",
    show_default=True,
    help="Commander nhi-report date window (today, last_30_days, year_to_date, etc.).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "table"]),
    default="json",
    show_default=True,
    help="Output format (json or table).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON envelope (compatibility flag).")
@_common_report_options("Fingerprint nhi_id values in JSON output")
@click.pass_context
def report_nhi_audit(
    ctx: click.Context,
    manifest_paths: tuple[Path, ...],
    tier_limit: int | None,
    created: str,
    output_format: str,
    as_json: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Unified NHI inventory, tier compliance (KPAM-1776/AI-388/KPAM-1668), and license optimization."""
    from keeper_manifest.cli._report.common import (
        ReportOutputLeakError,
        enforce_report_output_safety,
    )
    from keeper_manifest.cli._report.nhi_audit import (
        render_nhi_audit_table,
        run_nhi_audit_report,
    )

    provider_mode = (ctx.obj or {}).get("provider", "mock")
    provider_inst: Any | None = None
    if provider_mode in {"commander", "service"}:
        try:
            factory = getattr(cli_main, "_make_provider_from_ctx", _make_provider_from_ctx)
            provider_inst = factory(ctx)
        except Exception:
            provider_inst = None
    elif provider_mode == "mock" and not manifest_paths:
        provider_inst = (ctx.obj or {}).get("_ksm_report_provider_instance")
        if provider_inst is None:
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
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)

    if output_format == "table" and not as_json:
        try:
            text = enforce_report_output_safety(render_nhi_audit_table(payload))
        except ReportOutputLeakError as exc:
            click.echo(f"report refused: output failed leak check: {exc.warnings!r}", err=True)
            sys.exit(EXIT_GENERIC)
        click.echo(text)
        sys.exit(EXIT_OK)

    _emit_report_json(payload)


@report_cli.command("msp-license")
@_json_compat_option("Emit JSON envelope (default; kept for parity)")
@_common_report_options("Fingerprint mc_enterprise_id values instead of printing raw IDs")
@click.pass_context
def report_msp_license(
    ctx: click.Context,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """MSP managed-company seat allocation and license summary."""
    from keeper_manifest.cli._report.msp_license import run_msp_license_report

    provider_mode = (ctx.obj or {}).get("provider")
    provider_inst: Any = None
    if provider_mode == "mock":
        provider_inst = (ctx.obj or {}).get("_msp_report_provider_instance")
        if provider_inst is None:
            from keeper_manifest.providers.mock import MockProvider

            provider_inst = MockProvider()
    elif provider_mode == "commander":
        try:
            provider_inst = CommanderCliProvider(
                keeper_bin=keeper_bin,
                config_file=os.environ.get("KEEPER_CONFIG"),
                keeper_password=os.environ.get("KEEPER_PASSWORD"),
            )
            if not provider_inst._can_attempt_in_process_login():
                provider_inst = None
        except Exception:  # noqa: BLE001
            provider_inst = None

    try:
        payload = run_msp_license_report(
            provider=provider_inst,
            quiet=quiet,
            sanitize_uids=sanitize_uids,
            keeper_bin=keeper_bin,
            config_file=os.environ.get("KEEPER_CONFIG"),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)
    _emit_report_json(payload)


def _write_or_echo(text: str, output_path: str | None) -> None:
    """Write *text* atomically with 0600 permissions to *output_path*, refusing symlinks/non-regular files."""
    if not output_path:
        click.echo(text, nl=False)
        return
    out_path = Path(output_path)
    if os.name == "nt":
        unsafe_reason = is_windows_unsafe_path_name(out_path)
        if unsafe_reason is not None:
            raise click.ClickException(f"refusing to write report output: {unsafe_reason}")
    if is_symlink_or_junction(out_path):
        raise click.ClickException(
            f"refusing to write report output to symlink or junction: {safe_text(out_path, mode='plain')}"
        )
    try:
        st = os.lstat(out_path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise click.ClickException(
            f"report output path inaccessible: {safe_text(out_path, mode='plain')}: {exc}"
        ) from exc
    if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode)):
        raise click.ClickException(
            f"refusing to write report output to non-regular path: {safe_text(out_path, mode='plain')}"
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_path.name}.", suffix=".tmp", dir=out_path.parent)
    tmp_path = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)  # codeql[py/clear-text-storage-sensitive-data]
            handle.flush()
            os.fsync(handle.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(tmp_path, 0o600)
        if is_symlink_or_junction(out_path):
            raise click.ClickException(
                f"refusing to write report output to symlink or junction: {safe_text(out_path, mode='plain')}"
            )
        os.replace(tmp_path, out_path)
    finally:
        tmp_path.unlink(missing_ok=True)
