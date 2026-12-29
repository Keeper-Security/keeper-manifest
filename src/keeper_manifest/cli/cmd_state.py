"""State and journal inspection / reconciliation CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.checkpoint import RunJournal
from keeper_manifest.core.lock import ApplyLockError


@click.group("state")
def state_group() -> None:
    """Inspect and reconcile local apply-journal state files."""


@state_group.command("status")
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON status.")
def state_status(manifest_path: Path, as_json: bool) -> None:
    """Show apply journal status and unresolved operations for MANIFEST_PATH."""

    try:
        info = RunJournal.inspect_file(manifest_path)
    except (ValueError, PermissionError) as exc:
        if as_json:
            km_output.emit_json({"ok": False, "error": str(exc)}, indent=2)
        else:
            km_output.emit_err(f"state status failed: {exc}")
        sys.exit(1)
    if as_json:
        km_output.emit_json(info, indent=2, sort_keys=True)
        return
    if not info["exists"]:
        km_output.emit_terminal(f"No apply journal found for {info['manifest_path']}.")
        return
    km_output.emit_terminal(
        f"Journal: {info['journal_path']} "
        f"(runs={info['run_count']}, events={info['event_count']}, "
        f"unresolved={info['unresolved_count']})"
    )
    for op in info["unresolved"]:
        km_output.emit_terminal(
            f"  - [{op['phase']}] {op['action']} {op['resource_type']} "
            f"uid_ref={op['uid_ref']} keeper_uid={op['keeper_uid'] or '<none>'}"
        )


@state_group.command("reconcile")
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--clear-stale/--no-clear-stale",
    default=True,
    help="Clear unresolved/uncertain journal operations after inspection (default: enabled).",
)
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output.")
def state_reconcile(manifest_path: Path, clear_stale: bool, as_json: bool) -> None:
    """Reconcile or clear unresolved apply-journal operations for MANIFEST_PATH."""

    try:
        report = RunJournal.reconcile_file(manifest_path, clear_stale=clear_stale)
    except (ValueError, ApplyLockError, PermissionError) as exc:
        if as_json:
            km_output.emit_json({"ok": False, "error": str(exc)}, indent=2)
        else:
            km_output.emit_err(f"state reconcile failed: {exc}")
        sys.exit(1)
    if as_json:
        km_output.emit_json({"ok": True, **report}, indent=2, sort_keys=True)
        return
    if not report["exists"]:
        km_output.emit_terminal(
            f"No apply journal found for {report['manifest_path']}; nothing to reconcile."
        )
        return
    km_output.emit_terminal(
        f"Reconciled {report['reconciled']} operation(s) in {report['journal_path']} "
        f"(remaining_unresolved={report['remaining_unresolved']})."
    )
