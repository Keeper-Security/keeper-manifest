"""``keeper-manifest verify`` - integrity verification for legacy migration run-dirs.

:public: CLI command module. The Python helpers it imports from
``cmd_adopt`` remain internal implementation details.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import click
from rich.console import Console

from keeper_manifest.cli.audit_chain import AuditChainCorrupt, resolve_audit_log_path
from keeper_manifest.cli.cmd_adopt import (
    _check_contract_version,
    _parse_manifest_csv,
    _verify_audit_log,
    _verify_manifest_csv_sidecar,
    _verify_output_signature,
    _verify_sha256sums,
    _verify_signed_inventory_hash,
)
from keeper_manifest.core.adoption.integrity import _artifact_present, verified_artifact_operation

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_CAPABILITY = 5


_STRICT_REQUIRED = (
    "audit.log",
    "inventory.json",
    "manifest.csv",
    "manifest.csv.sha256",
    "records_import.json",
    "SHA256SUMS.txt",
)


def _missing_required(run_dir: Path, names: tuple[str, ...]) -> list[str]:
    missing: list[str] = []
    for name in names:
        path = resolve_audit_log_path(run_dir / name) if name == "audit.log" else run_dir / name
        if not path.exists():
            missing.append(name)
    return missing


@click.command("verify")
@click.argument("run_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Require all legacy migration v1.1 integrity artifacts before verifying.",
)
@click.option(
    "--require-output-signature",
    is_flag=True,
    default=False,
    help="Require SHA256SUMS.txt.minisig before consuming migration output.",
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
    help=(
        "Keeper record UID containing the minisign public key. "
        "Current offline CLI sessions should use --signature-pubkey FILE."
    ),
)
@verified_artifact_operation
def verify_cmd(
    run_dir: Path,
    strict: bool,
    require_output_signature: bool,
    signature_pubkey: Path | None,
    signature_pubkey_keeper_record: str | None,
) -> None:
    """Verify legacy migration run-dir integrity without importing or writing markers.

    Non-strict mode verifies the artifacts that are present and still requires
    ``manifest.csv`` plus ``inventory.json`` for contract inspection. Strict mode
    also requires ``audit.log``, ``manifest.csv.sha256``, ``records_import.json``,
    and ``SHA256SUMS.txt``.
    """
    console = Console()
    contract_checked = False

    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    if require_output_signature:
        _verify_output_signature(
            run_dir,
            console,
            signature_pubkey=signature_pubkey,
            signature_pubkey_keeper_record=signature_pubkey_keeper_record,
            verbose=strict,
        )
        if not _verify_signed_inventory_hash(run_dir, console):
            sys.exit(EXIT_CAPABILITY)
        try:
            _check_contract_version(run_dir, console)
        except ImportError as exc:
            km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
            sys.exit(EXIT_GENERIC)
        contract_checked = True

    missing_core = _missing_required(run_dir, ("manifest.csv", "inventory.json"))
    if missing_core:
        km_output.emit_rich_segments(
            [
                ("error: ", "red"),
                ("missing required artifact(s): " + ", ".join(missing_core), None),
            ],
            console=console,
        )
        sys.exit(EXIT_GENERIC)

    if strict:
        missing = _missing_required(run_dir, _STRICT_REQUIRED)
        if missing:
            km_output.emit_rich_segments(
                [
                    ("error: ", "red"),
                    ("strict verification missing artifact(s): " + ", ".join(missing), None),
                ],
                console=console,
            )
            sys.exit(EXIT_CAPABILITY)

    if not contract_checked:
        try:
            _check_contract_version(run_dir, console)
        except ImportError as exc:
            km_output.emit_rich_segments([("error: ", "red"), (str(exc), None)], console=console)
            sys.exit(EXIT_GENERIC)

    audit_log = resolve_audit_log_path(run_dir / "audit.log")
    if _artifact_present(audit_log):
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

    if not _verify_manifest_csv_sidecar(run_dir, console, verbose=strict):
        sys.exit(EXIT_CAPABILITY)

    sha_file = run_dir / "SHA256SUMS.txt"
    if _artifact_present(sha_file):
        if not _verify_sha256sums(run_dir, console, verbose=strict):
            sys.exit(EXIT_CAPABILITY)

    try:
        manifest_rows = _parse_manifest_csv(run_dir / "manifest.csv")
    except (OSError, csv.Error, ImportError) as exc:
        km_output.emit_rich_segments(
            [("error: ", "red"), (f"cannot read manifest.csv: {type(exc).__name__}", None)],
            console=console,
        )
        sys.exit(EXIT_GENERIC)

    km_output.emit_rich_table(
        None,
        ["Check", "Status"],
        [
            ["contract", "ok"],
            ["audit.log", "ok" if _artifact_present(audit_log) else "skipped"],
            [
                "manifest.csv.sha256",
                "ok" if _artifact_present(run_dir / "manifest.csv.sha256") else "skipped",
            ],
            ["SHA256SUMS.txt", "ok" if _artifact_present(sha_file) else "skipped"],
            ["manifest rows", len(manifest_rows)],
        ],
        console=console,
        show_header=True,
        header_style="bold",
    )
    km_output.emit_rich_line("verify ok", style="green", console=console)
    sys.exit(EXIT_OK)


__all__ = ["verify_cmd"]
