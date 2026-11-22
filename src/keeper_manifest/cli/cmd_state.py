"""State and journal inspection / reconciliation CLI commands."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from keeper_manifest.core.checkpoint import RunJournal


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
    except ValueError as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            click.echo(f"state status failed: {exc}", err=True)
        sys.exit(1)
    if as_json:
        click.echo(json.dumps(info, indent=2, sort_keys=True))
        return
    if not info["exists"]:
        click.echo(f"No apply journal found for {info['manifest_path']}.")
        return
    click.echo(
        f"Journal: {info['journal_path']} "
        f"(runs={info['run_count']}, events={info['event_count']}, "
        f"unresolved={info['unresolved_count']})"
    )
    for op in info["unresolved"]:
        click.echo(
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
    except ValueError as exc:
        if as_json:
            click.echo(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            click.echo(f"state reconcile failed: {exc}", err=True)
        sys.exit(1)
    if as_json:
        click.echo(json.dumps({"ok": True, **report}, indent=2, sort_keys=True))
        return
    if not report["exists"]:
        click.echo(f"No apply journal found for {report['manifest_path']}; nothing to reconcile.")
        return
    click.echo(
        f"Reconciled {report['reconciled']} operation(s) in {report['journal_path']} "
        f"(remaining_unresolved={report['remaining_unresolved']})."
    )
