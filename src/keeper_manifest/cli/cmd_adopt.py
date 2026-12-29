"""``keeper-manifest adopt`` - adopt legacy migrated records under Keeper Manifest ownership.

Consumes a legacy run-dir (OUTPUT_CONTRACT.md v1.0) and either reports the
adoption plan or writes ``keeper_declarative_manager`` ownership markers on the
matched target records via the Commander SDK.

Run-dir layout expected::

    <run-dir>/
    ├── inventory.json
    ├── manifest.csv
    ├── records_export/          # <source_uid>.json per record (v1.x)
    ├── audit.log                # or records_export/audit.log
    └── SHA256SUMS.txt
"""

from __future__ import annotations

from keeper_manifest.core.adoption import (
    _AdoptionRow,
    _build_inventory_lookup,
    _build_manifest_yaml,
    _check_contract_version,
    _check_inventory_schema_version,
    _collect_rows,
    _commander_server_allowlist,
    _fetch_custom_type_fields,
    _has_ownership_marker,
    _iter_sha256sum_entries,
    _load_signature_pubkey,
    _max_artifact_bytes,
    _max_artifact_depth,
    _max_manifest_csv_rows,
    _max_signature_pubkey_bytes,
    _normalise_record_type,
    _open_commander_session,
    _parse_manifest_csv,
    _read_bytes_artifact,
    _read_json_artifact,
    _read_suspect_marker,
    _read_text_artifact,
    _records_export_dir,
    _records_export_dirname,
    _resolve_from_record_type_cache,
    _safe_export_path,
    _safe_open,
    _sanitize_artifact_path,
    _sha256_python_fallback,
    _sha256sum_path_matches,
    _validate_commander_config,
    _validate_sha256sum_path,
    _validate_source_uid,
    _verify_audit_log,
    _verify_manifest_csv_sidecar,
    _verify_output_signature,
    _verify_sha256sums,
    _verify_signed_inventory_hash,
    _write_markers,
    _write_output_manifest,
)

__all__ = [
    "adopt_cmd",
    "_AdoptionRow",
    "_build_inventory_lookup",
    "_build_manifest_yaml",
    "_check_contract_version",
    "_check_inventory_schema_version",
    "_collect_rows",
    "_commander_server_allowlist",
    "_fetch_custom_type_fields",
    "_has_ownership_marker",
    "_iter_sha256sum_entries",
    "_load_signature_pubkey",
    "_max_artifact_bytes",
    "_max_artifact_depth",
    "_max_manifest_csv_rows",
    "_max_signature_pubkey_bytes",
    "_normalise_record_type",
    "_open_commander_session",
    "_parse_manifest_csv",
    "_read_bytes_artifact",
    "_read_json_artifact",
    "_read_suspect_marker",
    "_read_text_artifact",
    "_records_export_dir",
    "_records_export_dirname",
    "_resolve_from_record_type_cache",
    "_safe_export_path",
    "_safe_open",
    "_sanitize_artifact_path",
    "_sha256_python_fallback",
    "_sha256sum_path_matches",
    "_validate_commander_config",
    "_validate_sha256sum_path",
    "_validate_source_uid",
    "_verify_audit_log",
    "_verify_manifest_csv_sidecar",
    "_verify_output_signature",
    "_verify_sha256sums",
    "_verify_signed_inventory_hash",
    "_write_markers",
    "_write_output_manifest",
]
import csv
import re
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console

import keeper_manifest.core.adoption.engine as _adoption_engine
from keeper_manifest._obs import get_logger, log_event
from keeper_manifest.cli.audit_chain import (
    AuditChainCorrupt,
    resolve_audit_log_path,
)
from keeper_manifest.core.adoption.integrity import verified_artifact_operation

_adoption_engine._COMMANDER_SESSION = None

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_FORMAT = 2
EXIT_CAPABILITY = 5
DEFAULT_MAX_ARTIFACT_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_DEPTH = 64
DEFAULT_MAX_MANIFEST_CSV_ROWS = 1000000
DEFAULT_MAX_SIGNATURE_PUBKEY_BYTES = 16 * 1024
DEFAULT_COMMANDER_SERVER_ALLOWLIST = (
    "keepersecurity.com",
    "keepersecurity.eu",
    "keepersecurity.com.au",
    "govcloud.keepersecurity.us",
)
_LOG = get_logger(__name__)
_SOURCE_UID_PATTERN = re.compile("^[A-Za-z0-9_-]{1,64}$")
_SHA256SUMS_PATH_PATTERN = re.compile("^[A-Za-z0-9_./-]+$")
_SUPPORTED_CONTRACT_VERSIONS = {"1.0", "1.1"}
_DEFAULT_CONTRACT_VERSION = "1.0"
_SUPPORTED_INVENTORY_SCHEMA_VERSIONS = frozenset({"1.0", "1.1"})
_RECORDS_EXPORT_DIR_NAMES = ("records_export", "records-export")
_REQUIRED_SHA256SUM_FILES = frozenset({"inventory.json", "manifest.csv", "records_import.json"})
_RECORD_TYPE_CACHE: dict[str, list[dict[str, Any]]] = {}
_COMMANDER_SESSION: Any = None


@click.command("adopt")
@click.argument("run_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--output",
    "-o",
    default=None,
    type=click.Path(path_type=Path),
    help="Write manifest YAML here (default: stdout when --dry-run)",
)
@click.option("--dry-run", is_flag=True, default=False, help="Show plan without writing markers")
@click.option("--auto-approve", is_flag=True, default=False, help="Skip confirmation prompt")
@click.option(
    "--skip-audit-verify", is_flag=True, default=False, help="Skip audit.log chain verification"
)
@click.option("--skip-sha256", is_flag=True, default=False, help="Skip SHA256SUMS.txt verification")
@click.option(
    "--allow-unsigned-artifacts",
    is_flag=True,
    default=False,
    help="Allow consuming migration run-dir outputs lacking SHA256SUMS.txt when dry-run is disabled.",
)
@click.option(
    "--suspect-threshold",
    default=0,
    show_default=True,
    type=int,
    help="Max allowed suspect-marker rows before aborting",
)
@click.option("--verbose", "-v", is_flag=True, default=False, help="Extra logging")
@click.option(
    "--require-output-signature",
    is_flag=True,
    default=False,
    help="Require SHA256SUMS.txt.minisig before consuming migration tool output.",
)
@click.option(
    "--signature-pubkey",
    default=None,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Minisign public key file used to verify SHA256SUMS.txt.minisig.",
)
@click.option(
    "--signature-pubkey-keeper-record",
    default=None,
    help="Keeper record UID containing the minisign public key. Current offline CLI sessions should use --signature-pubkey FILE.",
)
@click.option(
    "--commander-config",
    default=None,
    envvar="KEEPER_MANIFEST_KEEPER_CONFIG",
    help="Path to Keeper Commander config (e.g. ~/.keeper/config.json). When provided, resolves custom record type field schemas from the live vault.",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
)
@verified_artifact_operation
def adopt_cmd(
    run_dir: Path,
    output: Path | None,
    dry_run: bool,
    auto_approve: bool,
    skip_audit_verify: bool,
    skip_sha256: bool,
    allow_unsigned_artifacts: bool,
    suspect_threshold: int,
    verbose: bool,
    require_output_signature: bool,
    signature_pubkey: Path | None,
    signature_pubkey_keeper_record: str | None,
    commander_config: Path | None,
) -> None:
    """Adopt legacy migrated records under Keeper Manifest ownership.

    Reads a legacy run-dir (OUTPUT_CONTRACT.md v1.0), verifies integrity,
    and writes ``keeper_declarative_manager`` ownership markers on paired
    target records via the Commander SDK.

    Only rows with status=paired and a non-empty target_uid are candidates.
    Rows with a pre-existing marker are flagged as suspect.

    \x08
    Exit codes:
      0 = adoption complete (or dry-run summary shown)
      1 = run-dir invalid or unexpected error
      5 = audit chain corrupt or suspect-threshold exceeded
    """
    console = Console()
    log_event(
        _LOG,
        "adopt_import.start",
        run_dir=str(run_dir),
        dry_run=dry_run,
        skip_audit_verify=skip_audit_verify,
        skip_sha256=skip_sha256,
        require_output_signature=require_output_signature,
    )
    if commander_config is not None:
        try:
            _validate_commander_config(Path(commander_config))
        except ImportError as e:
            raise click.BadParameter(str(e), param_hint="--commander-config") from e
    if require_output_signature and skip_sha256:
        console.print(
            "[red]error:[/] --require-output-signature and --skip-sha256 cannot be combined: --require-output-signature only verifies the signed inventory.json hash, so skipping SHA256SUMS.txt verification would leave manifest.csv unverified against the signed artifact set"
        )
        sys.exit(EXIT_CAPABILITY)
    contract_checked = False
    if not dry_run and (not require_output_signature) and (not allow_unsigned_artifacts):
        console.print(
            "[red]error:[/] detached output signature is required for live adoption; pass --require-output-signature with a trusted public key, or explicitly pass --allow-unsigned-artifacts for a controlled exception"
        )
        sys.exit(EXIT_CAPABILITY)
    if require_output_signature:
        _verify_output_signature(
            run_dir,
            console,
            signature_pubkey=signature_pubkey,
            signature_pubkey_keeper_record=signature_pubkey_keeper_record,
            verbose=verbose,
        )
        if not _verify_signed_inventory_hash(run_dir, console):
            sys.exit(EXIT_CAPABILITY)
        try:
            _check_contract_version(run_dir, console)
        except ImportError as exc:
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
            sys.exit(EXIT_GENERIC)
        contract_checked = True
    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    manifest_csv = run_dir / "manifest.csv"
    if not manifest_csv.exists():
        km_output.emit_rich_segments(
            [
                ("error: ", "red"),
                (f"{run_dir} does not contain manifest.csv - not a migration run-dir", None),
            ],
            console=console,
        )
        sys.exit(EXIT_GENERIC)
    audit_log = resolve_audit_log_path(run_dir / "audit.log")
    if not skip_audit_verify:
        if not audit_log.exists():
            km_output.emit_rich_segments(
                [
                    ("warn: ", "yellow"),
                    ("audit.log not found - pass --skip-audit-verify to suppress this check", None),
                ],
                console=console,
            )
            sys.exit(EXIT_CAPABILITY)
        try:
            _verify_audit_log(audit_log)
        except AuditChainCorrupt as exc:
            km_output.emit_rich_segments(
                [("audit chain corrupt: ", "red"), (str(exc), None)], console=console
            )
            sys.exit(EXIT_CAPABILITY)
        except ImportError as exc:
            km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
            sys.exit(EXIT_GENERIC)
        if verbose:
            km_output.emit_rich_segments(
                [
                    ("audit.log: ", "green"),
                    ("hash chain consistent (not cryptographically signed)", None),
                ],
                console=console,
            )
        log_event(_LOG, "adopt_import.audit_verified", run_dir=str(run_dir))
    if not skip_sha256:
        if not _verify_manifest_csv_sidecar(run_dir, console, verbose):
            sys.exit(EXIT_CAPABILITY)
        if not _verify_sha256sums(
            run_dir,
            console,
            verbose,
            dry_run=dry_run,
            allow_unsigned_artifacts=allow_unsigned_artifacts,
        ):
            sys.exit(EXIT_CAPABILITY)
        log_event(_LOG, "adopt_import.sha256_verified", run_dir=str(run_dir))
    if not contract_checked:
        try:
            _check_contract_version(run_dir, console)
        except ImportError as exc:
            km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
            sys.exit(EXIT_GENERIC)
    try:
        manifest_rows = _parse_manifest_csv(manifest_csv)
    except (OSError, csv.Error, ImportError) as exc:
        km_output.emit_rich_segments(
            [("error: ", "red"), (f"cannot read manifest.csv: {type(exc).__name__}", None)],
            console=console,
        )
        sys.exit(EXIT_GENERIC)
    records_export_dir = _records_export_dir(run_dir)
    try:
        paired, unpaired_count, skipped_count = _collect_rows(
            manifest_rows, records_export_dir, verbose, console, suspect_threshold
        )
    except ImportError as exc:
        km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
        sys.exit(EXIT_GENERIC)
    suspect_rows = [r for r in paired if r.suspect]
    suspect_count = len(suspect_rows)
    clean_paired = [r for r in paired if not r.suspect]
    km_output.emit_rich_table(
        None,
        ["Category", "Count"],
        [
            ["paired (adoption candidates)", len(clean_paired)],
            ["suspect (pre-existing marker)", suspect_count],
            ["unpaired / ambiguous", unpaired_count],
            ["skipped", skipped_count],
        ],
        console=console,
        show_header=True,
        header_style="bold",
    )
    log_event(
        _LOG,
        "adopt_import.rows_collected",
        paired=len(clean_paired),
        suspect=suspect_count,
        unpaired=unpaired_count,
        skipped=skipped_count,
    )
    if suspect_count > suspect_threshold:
        km_output.emit_rich_segments(
            [
                ("abort: ", "red"),
                (
                    f"{suspect_count} suspect row(s) exceeds threshold {suspect_threshold}. "
                    f"Inspect {records_export_dir.name}/ for pre-existing ownership markers before proceeding.",
                    None,
                ),
            ],
            console=console,
        )
        sys.exit(EXIT_CAPABILITY)
    manifest_name = run_dir.name
    if dry_run and (not clean_paired):
        if output:
            content = _build_manifest_yaml(clean_paired, manifest_name, commander_config)
            if not _write_output_manifest(output, content, console):
                sys.exit(EXIT_GENERIC)
            km_output.emit_rich_line(f"manifest YAML written to {output}", console=console)
        else:
            click.echo("Dry-run: no records adopted, nothing to write.")
        raise SystemExit(0)
    if not clean_paired:
        km_output.emit_rich_line("no paired records to adopt.", console=console)
        if output:
            content = _build_manifest_yaml(clean_paired, manifest_name, commander_config)
            if not _write_output_manifest(output, content, console):
                sys.exit(EXIT_GENERIC)
            km_output.emit_rich_line(f"manifest YAML written to {output}", console=console)
        sys.exit(EXIT_OK)
    if dry_run:
        km_output.emit_rich_segments(
            [("dry-run: ", "dim"), (f"{len(clean_paired)} record(s) would be adopted", None)],
            console=console,
        )
        if output:
            content = _build_manifest_yaml(clean_paired, manifest_name, commander_config)
            if not _write_output_manifest(output, content, console):
                sys.exit(EXIT_GENERIC)
            km_output.emit_rich_line(f"manifest YAML written to {output}", console=console)
        elif verbose:
            km_output.emit_rich_segments(
                [(_build_manifest_yaml(clean_paired, manifest_name, commander_config), None)],
                console=console,
                allow_newlines=True,
            )
        log_event(_LOG, "adopt_import.dry_run_complete", candidates=len(clean_paired))
        sys.exit(EXIT_OK)
    if not auto_approve:
        click.confirm(
            f"Adopt {len(clean_paired)} record(s) by writing ownership markers?", abort=True
        )
    outcomes = _write_markers(clean_paired, manifest_name, console, verbose)
    adopted = sum(1 for o in outcomes if o["status"] == "adopted")
    errors = sum(1 for o in outcomes if o["status"] == "error")
    km_output.emit_rich_segments(
        [("done: ", "green"), (f"{adopted} adopted, {errors} error(s)", None)],
        console=console,
    )
    log_event(_LOG, "adopt_import.complete", adopted=adopted, errors=errors)
    if output:
        content = _build_manifest_yaml(clean_paired, manifest_name, commander_config)
        if not _write_output_manifest(output, content, console):
            sys.exit(EXIT_GENERIC)
        km_output.emit_rich_line(f"manifest YAML written to {output}", console=console)
    if errors:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
