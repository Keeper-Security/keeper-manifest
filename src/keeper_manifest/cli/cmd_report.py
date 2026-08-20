"""Report CLI command group for keeper-manifest."""

from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import click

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
  vault-health                Vault posture findings from list-records metadata.
  ksm-usage                   KSM app/share usage summary.
  team-roles                  Enterprise team → roles → managed-node permission matrix (enterprise-info).
  team-report                 Enterprise team rows from enterprise-info.
  role-report                 Per-role enforcement, members, and scoped nodes (enterprise-info + enterprise-role).
  personal-shared-candidates  Personal-vault records exhibiting shared-secret behaviour (promotion candidates).
"""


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
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint record_uid values instead of printing raw UIDs",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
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

    try:
        payload = run_password_report(
            policy=policy,
            folder=folder,
            verbose=verbose,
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
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint record_uid values in JSON output",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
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

    try:
        payload = run_compliance_report(
            node=node,
            username=username,
            team=team,
            rebuild=rebuild,
            no_cache=no_cache,
            no_fail_on_empty=no_fail_on_empty,
            quiet=quiet,
            sanitize_uids=sanitize_uids,
            keeper_bin=keeper_bin,
            config_file=os.environ.get("KEEPER_CONFIG"),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)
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
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint record_uid when using --record-details",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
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

    try:
        payload = run_security_audit_report(
            nodes=node,
            record_details=record_details,
            breachwatch=breachwatch,
            score_type=score_type,
            force=force,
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


@report_cli.command("risk-report")
@click.option(
    "--description",
    is_flag=True,
    help="Include Commander benchmark descriptions when available",
)
@click.option(
    "--quiet",
    is_flag=True,
    help="Keep output in quiet report mode",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
def report_risk_report(
    description: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise risk benchmark rows via ``keeper risk-management``."""
    from keeper_manifest.cli._report.risk import run_risk_report

    try:
        payload = run_risk_report(
            description=description,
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


@report_cli.command("vault-health")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON (default; compatibility flag)")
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
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint record_uid values in JSON output",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
def report_vault_health(
    as_json: bool,
    shared_threshold: int,
    stale_days: int,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Summarize vault counts, shared folders, orphans, and password posture via ``list-records`` + ``shared-folder-list`` JSON."""
    _ = as_json
    from keeper_manifest.cli._report.vault_health import run_vault_health_report

    try:
        payload = run_vault_health_report(
            shared_threshold=shared_threshold,
            stale_days=stale_days,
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


@report_cli.command("team-report")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON envelope (default; CLI parity)")
@click.option(
    "--node", default=None, help="Limit enterprise + compliance reports to this node (name or UID)"
)
@click.option("--team", multiple=True, help="Limit to team UID or name (repeatable)")
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint team_uid values instead of printing raw UIDs",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
def report_team_report(
    as_json: bool,
    node: str | None,
    team: tuple[str, ...],
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Per-team members, role names, and shared-folder rows (enterprise + compliance)."""
    _ = as_json  # CLI parity; envelope is always JSON on stdout
    from keeper_manifest.cli._report.team_report_cmd import run_team_report

    try:
        payload = run_team_report(
            node=node,
            teams=team,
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


@report_cli.command("team-roles")
@click.option("--node", default=None, help="Node ID or name (Commander --node)")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON (default; kept for compatibility)")
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint team_uid / role_id values instead of raw identifiers",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
def report_team_roles(
    node: str | None,
    as_json: bool,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise team → roles → permission matrix from ``keeper enterprise-info``."""
    from keeper_manifest.cli._report.team_roles import run_team_roles_report

    try:
        payload = run_team_roles_report(
            node=node,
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


@report_cli.command("ksm-usage")
@click.option("--json", "as_json", is_flag=True, help="Emit KSM usage as JSON")
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint app_uid values in JSON output; suppress table when --json is set",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in output",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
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
@click.option(
    "--json", "as_json", is_flag=True, help="Emit JSON envelope (default; kept for parity)"
)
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
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint role identifiers in nested structures (role/member IDs)",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
def report_role_report(
    as_json: bool,
    role_filter: str | None,
    node: str | None,
    quiet: bool,
    sanitize_uids: bool,
    keeper_bin: str | None,
) -> None:
    """Enterprise role summary via ``enterprise-info -r`` + ``enterprise-role --format json``."""
    del as_json

    from keeper_manifest.cli._report.role_report import run_role_report

    try:
        payload = run_role_report(
            node=node,
            role=role_filter,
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
@click.option(
    "--quiet",
    is_flag=True,
    help="Fingerprint record_uid values instead of printing raw UIDs",
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in all string fields (live-transcript mode)",
)
@click.option(
    "--keeper-bin",
    default=None,
    envvar="KEEPER_BIN",
    help="Path to keeper CLI (default: keeper on PATH)",
)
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

    try:
        payload = run_personal_shared_candidates(
            days=days,
            min_score=min_score,
            quiet=quiet,
            sanitize_uids=sanitize_uids,
            keeper_bin=keeper_bin,
            config_file=os.environ.get("KEEPER_CONFIG"),
            password=os.environ.get("KEEPER_PASSWORD"),
        )
    except CapabilityError as exc:
        _emit_report_error(exc)
        sys.exit(EXIT_CAPABILITY)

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
        from keeper_manifest.providers.commander_service_provider import (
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
    result = {"target_mc": target_mc, "roles": roles, "count": len(roles)}
    click.echo(json.dumps(result, indent=2))


def _write_or_echo(text: str, output_path: str | None) -> None:
    """Write *text* to *output_path* if given, otherwise echo to stdout."""
    if output_path:
        Path(output_path).write_text(  # codeql[py/clear-text-storage-sensitive-data]
            text, encoding="utf-8"
        )
    else:
        click.echo(text, nl=False)
