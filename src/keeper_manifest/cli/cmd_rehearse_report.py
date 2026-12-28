"""keeper-manifest rehearse-report - Keeper Manifest consumer for legacy migration service-mode rehearsal run-dirs.

:public: CLI command surface and report schema are public preview API.
:internal: Helper functions remain internal until D9 R1 exits preview status.

Phase: D9 R1 preview - API shape locked, CI-safe summary implemented.

Contract (to be implemented):
    Input:  a legacy migration rehearsal run-dir produced by ``keeper-migrate rehearse``
            (same artifact shape as a migration run-dir: audit.log, manifest.csv,
            inventory.json, records_import.json, SHA256SUMS.txt)
    Output: a drift report - JSON summary of what Keeper Manifest would plan/create/update
            after consuming the rehearsal run-dir via ``keeper-manifest adopt``

Design notes (from shared/context/d9-service-mode-rehearsal-proposal.md):
    - Bob (legacy migration side) owns the runner/auth/orchestration (~3 days, R0 phase)
    - Midas (Keeper Manifest side) owns this consumer and the drift report format (~2 hr, R1 phase)
    - R1 is gated on D1 (anonymised rehearsal-16 fixture) for meaningful testing
    - The JUnit-compatible report schema (R2) will wrap this command's output

Drift report schema (proposed, subject to R2 alignment with Bob):
    {
        "run_dir": str,              # absolute path to the rehearsal run-dir
        "keeper_manifest_version": str,          # keeper-manifest.__version__
        "contract_version": str,     # _contract_version from inventory.json or "1.0"
        "import_exit_code": int,     # exit code from keeper-manifest adopt
        "records_total": int,        # rows in manifest.csv
        "records_adopted": int,      # successfully adopted (ownership marker written)
        "records_suspect": int,      # flagged as suspect
        "records_error": int,        # errored during adoption
        "plan_summary": {            # from keeper-manifest plan after import
            "creates": int,
            "updates": int,
            "deletes": int,
        },
        "warnings": list[str],       # custom-type passthrough warnings etc.
        "errors": list[str],         # any hard errors
    }
"""

from __future__ import annotations

import json
import os
import tempfile
import xml.etree.ElementTree as ET  # nosec B405 - JUnit XML is only *generated* here (Element/SubElement/tostring); this module never parses untrusted XML
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.path_guard import (
    FORBIDDEN_REPO_WRITE_FILENAMES,
    FORBIDDEN_REPO_WRITE_SEGMENTS,
    atomic_write_text,
    is_symlink_or_junction,
    normalize_path_name,
    reject_symlink_ancestors,
    validate_repo_write_target,
)
from keeper_manifest.core.resource_limits import ResourceLimitError, read_json_file_limited

_MAX_INVENTORY_BYTES = 20 * 1024 * 1024
_MAX_INVENTORY_DEPTH = 64


@click.command("rehearse-report")
@click.argument("run_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--output", "-o", default="", help="Write JSON report to FILE (default: stdout).")
@click.option("--dry-run", is_flag=True, default=False, help="Do not write ownership markers.")
@click.option("--verbose", "-v", is_flag=True, default=False)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "junit"]),
    default="text",
    help="Output format: text (default) or junit XML.",
)
def rehearse_report_cmd(
    run_dir: Path,
    output: str,
    dry_run: bool,
    verbose: bool,
    output_format: str,
) -> None:
    """Consume a legacy rehearsal run-dir and emit a Keeper Manifest drift report.

    RUN_DIR must be a legacy migration-produced run-dir (audit.log, manifest.csv,
    inventory.json, SHA256SUMS.txt).  Runs keeper-manifest adopt internally
    and captures a structured drift summary for CI / JUnit reporting (D9 R1/R2).

    \b
    STATUS: preview - runs a CI-safe offline pipeline without mutating records.
    """
    if verbose:
        Console(stderr=True).print(
            "[yellow]warn:[/] rehearse-report is in preview; running adopt --dry-run "
            "plus mock plan only, without live marker writes."
        )
    report = _build_pipeline_report(run_dir)
    rendered = (
        _build_junit_xml(report)
        if output_format == "junit"
        else json.dumps(report, indent=2, sort_keys=True) + "\n"
    )
    _emit_report(rendered, output)


def _build_junit_xml(report: dict[str, Any], suite_name: str = "keeper_manifest.rehearse") -> str:
    """Convert a drift report dict to a JUnit XML string.

    Each pipeline stage becomes a ``<testcase>``; a stage fails when the
    corresponding field exceeds the expected threshold.  The returned string is
    a well-formed XML document suitable for consumption by CI systems (Jenkins,
    GitHub Actions test-reporter, etc.).

    Exit-code constants (Keeper Manifest):
        EXIT_AUDIT    = 3  → audit-chain verification failed
        EXIT_CHECKSUM = 4  → SHA-256 checksum verification failed
    """
    _EXIT_AUDIT = 3
    _EXIT_CHECKSUM = 4

    import_exit_code: int = report.get("import_exit_code", 0)
    plan: dict[str, int] = report.get("plan_summary", {"creates": 0, "updates": 0, "deletes": 0})
    records_suspect: int = report.get("records_suspect", 0)
    warnings: list[str] = report.get("warnings", [])

    cases: list[tuple[str, bool, str]] = [
        (
            "audit_chain_verify",
            import_exit_code != _EXIT_AUDIT,
            f"import exited {import_exit_code} (EXIT_AUDIT={_EXIT_AUDIT})",
        ),
        (
            "sha256sums_verify",
            import_exit_code != _EXIT_CHECKSUM,
            f"import exited {import_exit_code} (EXIT_CHECKSUM={_EXIT_CHECKSUM})",
        ),
        (
            "records_import",
            import_exit_code == 0,
            f"import exited {import_exit_code} (expected 0)",
        ),
        (
            "drift_plan_creates",
            plan.get("creates", 0) == 0,
            f"unexpected creates: {plan.get('creates', 0)}",
        ),
        (
            "drift_plan_deletes",
            plan.get("deletes", 0) == 0,
            f"unexpected deletes: {plan.get('deletes', 0)}",
        ),
        (
            "suspect_markers",
            records_suspect == 0,
            f"suspect record count: {records_suspect}",
        ),
        (
            "custom_type_warnings",
            len(warnings) == 0,
            "; ".join(warnings),
        ),
    ]

    failures = sum(1 for _, passed, _ in cases if not passed)

    suite = ET.Element(
        "testsuite",
        name=suite_name,
        tests=str(len(cases)),
        failures=str(failures),
        errors="0",
        time="0",
    )

    for name, passed, failure_msg in cases:
        tc = ET.SubElement(suite, "testcase", name=name, classname=suite_name)
        if not passed:
            ET.SubElement(tc, "failure", message=failure_msg)

    try:
        ET.indent(suite)
    except AttributeError:
        pass

    return ET.tostring(suite, encoding="unicode", xml_declaration=False)


def _build_drift_report(
    run_dir: Path,
    import_outcomes: list[dict[str, Any]],
    plan_summary: dict[str, int],
    contract_version: str,
    warnings: list[str],
    errors: list[str],
    *,
    import_exit_code: int = 0,
) -> dict[str, Any]:
    """Build the structured drift report dict (used by rehearse_report_cmd when implemented).

    This function is the integration seam for D9 R1. Call it after running
    ``keeper-manifest adopt`` and ``keeper-manifest plan``, passing their structured outputs.
    The return value is JSON-serialisable and maps directly to the drift report schema
    documented in this module's docstring.
    """
    statuses = [str(row.get("status", "")) for row in import_outcomes]
    return {
        "run_dir": str(run_dir.resolve()),
        "keeper_manifest_version": _keeper_manifest_version(),
        "contract_version": contract_version,
        "import_exit_code": import_exit_code,
        "records_total": len(import_outcomes),
        "records_adopted": statuses.count("adopted"),
        "records_suspect": statuses.count("suspect"),
        "records_error": statuses.count("error"),
        "plan_summary": {
            "creates": int(plan_summary.get("creates", 0)),
            "updates": int(plan_summary.get("updates", 0)),
            "deletes": int(plan_summary.get("deletes", 0)),
        },
        "warnings": list(warnings),
        "errors": list(errors),
    }


def _build_pipeline_report(run_dir: Path) -> dict[str, Any]:
    """Run the offline rehearsal pipeline and build the structured report."""
    warnings: list[str] = []
    errors: list[str] = []
    import_outcomes, outcome_errors = _import_outcomes_from_run_dir(run_dir)
    errors.extend(outcome_errors)
    plan_summary = {"creates": 0, "updates": 0, "deletes": 0}

    with tempfile.TemporaryDirectory(prefix="keeper-manifest-rehearse-") as tmp:
        adopted_manifest = Path(tmp) / "adopted.yaml"
        import_exit_code, import_stdout, import_stderr = _run_adopt_dry_run(
            run_dir,
            adopted_manifest,
        )
        warnings.extend(_warning_lines(import_stdout, import_stderr))
        if import_exit_code != 0:
            errors.append(f"adopt dry-run exited {import_exit_code}")
        elif adopted_manifest.exists():
            plan_exit_code, plan_payload, plan_stderr = _run_mock_plan_json(adopted_manifest)
            warnings.extend(_warning_lines(plan_stderr))
            if plan_exit_code not in (0, 2):
                errors.append(f"mock plan exited {plan_exit_code}")
            if plan_payload is not None:
                plan_summary = _normalise_plan_summary(plan_payload)
        else:
            errors.append("adopt dry-run did not produce an output manifest")

    return _build_drift_report(
        run_dir=run_dir,
        import_outcomes=import_outcomes,
        plan_summary=plan_summary,
        contract_version=_read_contract_version(run_dir),
        warnings=warnings,
        errors=errors,
        import_exit_code=import_exit_code,
    )


def _run_adopt_dry_run(run_dir: Path, output_manifest: Path) -> tuple[int, str, str]:
    from keeper_manifest.cli.cmd_adopt import adopt_cmd
    from keeper_manifest.shim._runtime import _capture_direct, _run_click_command

    args = [str(run_dir), "--dry-run", "-o", str(output_manifest)]
    result = _capture_direct(
        ["adopt", *args],
        lambda: _run_click_command(adopt_cmd, args, "keeper-manifest adopt"),
    )
    return result.exit_code, result.stdout, result.stderr


def _run_mock_plan_json(manifest_path: Path) -> tuple[int, dict[str, Any] | None, str]:
    from keeper_manifest.shim._runtime import _capture_direct, _run_keeper_manifest_main

    args = ["--provider", "mock", "plan", str(manifest_path), "--json"]
    result = _capture_direct(
        args,
        lambda: _run_keeper_manifest_main(args),
    )
    payload: dict[str, Any] | None = None
    if result.stdout.strip():
        try:
            parsed = json.loads(result.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None
    return result.exit_code, payload, result.stderr


def _normalise_plan_summary(plan_payload: dict[str, Any]) -> dict[str, int]:
    summary = plan_payload.get("summary")
    if not isinstance(summary, dict):
        return {"creates": 0, "updates": 0, "deletes": 0}
    return {
        "creates": int(summary.get("creates", summary.get("create", 0)) or 0),
        "updates": int(summary.get("updates", summary.get("update", 0)) or 0),
        "deletes": int(summary.get("deletes", summary.get("delete", 0)) or 0),
    }


def _import_outcomes_from_run_dir(run_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    manifest_csv = run_dir / "manifest.csv"
    if not manifest_csv.exists():
        return [], ["manifest.csv: missing"]
    try:
        from keeper_manifest.cli.cmd_adopt import _parse_manifest_csv

        rows = _parse_manifest_csv(manifest_csv)
    except Exception as exc:  # noqa: BLE001 - report captures artifact errors
        return [], [f"manifest.csv: {type(exc).__name__}"]

    outcomes: list[dict[str, Any]] = []
    for row in rows:
        status = str(row.get("status", "")).lower()
        target_uid = row.get("target_uid")
        if status == "paired" and target_uid:
            outcomes.append({"status": "adopted"})
        elif status == "suspect":
            outcomes.append({"status": "suspect"})
        elif status == "error":
            outcomes.append({"status": "error"})
        else:
            outcomes.append({"status": "skipped"})
    return outcomes, []


def _warning_lines(*texts: str) -> list[str]:
    warnings: list[str] = []
    for text in texts:
        for line in text.splitlines():
            if "warn:" in line.lower():
                warnings.append(line.strip())
    return warnings


def _read_contract_version(run_dir: Path) -> str:
    inventory = run_dir / "inventory.json"
    if not inventory.exists():
        return "1.0"
    try:
        payload = read_json_file_limited(
            inventory,
            max_bytes=_MAX_INVENTORY_BYTES,
            max_depth=_MAX_INVENTORY_DEPTH,
            label="inventory.json",
            byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
    except (OSError, ResourceLimitError, UnicodeDecodeError):
        return "1.0"
    if not isinstance(payload, dict):
        return "1.0"
    return str(payload.get("_contract_version") or "1.0")


def _emit_report(rendered: str, output: str) -> None:
    if output:
        dest = Path(output)
        raw_out = os.fspath(dest)
        if not raw_out or raw_out.startswith("-"):
            raise click.ClickException(f"refusing to write report to unsafe path: {dest}")
        cwd = Path.cwd()
        cwd_abs = cwd.absolute()
        cwd_res = cwd.resolve()
        root_for_write: Path | None = None
        try:
            if not dest.is_absolute():
                validate_repo_write_target(dest, label="rehearse-report output")
                reject_symlink_ancestors(dest, cwd, label="rehearse-report output")
                root_for_write = cwd
            else:
                dest_abs = dest.absolute()
                resolved_dest = dest.resolve(strict=False)
                if dest_abs.is_relative_to(cwd_abs) or resolved_dest.is_relative_to(cwd_res):
                    rel = (
                        dest_abs.relative_to(cwd_abs)
                        if dest_abs.is_relative_to(cwd_abs)
                        else resolved_dest.relative_to(cwd_res)
                    )
                    validate_repo_write_target(rel, label="rehearse-report output")
                    reject_symlink_ancestors(dest, cwd, label="rehearse-report output")
                    root_for_write = cwd
                else:
                    for part in (*dest.parts, *resolved_dest.parts):
                        if normalize_path_name(part) in {
                            normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
                        }:
                            raise ValueError(
                                f"rehearse-report output targets forbidden directory {part!r}: {dest}"
                            )
                    if normalize_path_name(dest.name) in {
                        normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_FILENAMES
                    }:
                        raise ValueError(
                            f"rehearse-report output targets forbidden filename {dest.name!r}: {dest}"
                        )
            if is_symlink_or_junction(dest) or is_symlink_or_junction(dest.parent):
                raise ValueError(f"refusing to write report to symlink path: {dest}")
            if dest.exists() and not dest.is_file():
                raise ValueError(f"refusing to write report to non-regular path: {dest}")
            atomic_write_text(dest, rendered, mode=0o600, root=root_for_write)
        except (OSError, ValueError) as exc:
            raise click.ClickException(str(exc)) from exc
        return
    if rendered.lstrip().startswith("{"):
        km_output.emit_json_text(rendered, nl=rendered.endswith("\n"))
    else:
        km_output.emit_terminal_raw(rendered, nl=False)


def _keeper_manifest_version() -> str:
    try:
        from keeper_manifest import __version__
    except Exception:  # noqa: BLE001 - intentional broad catch: defensive import guard
        return "unknown"
    return __version__
