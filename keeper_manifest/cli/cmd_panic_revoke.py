"""Emergency manifest annotation command."""

from __future__ import annotations

import datetime
import sys
from pathlib import Path

import click
from rich.console import Console

EXIT_OK = 0
EXIT_GENERIC = 1


@click.command("panic-revoke")
@click.argument("uid_ref")
@click.option(
    "--manifest",
    "manifest_path",
    required=True,
    type=click.Path(exists=True),
    help="Manifest file to annotate.",
)
@click.option("--reason", required=True, help="Reason for revocation (required for audit trail).")
@click.option("--dry-run", is_flag=True, default=False)
def panic_revoke(
    uid_ref: str,
    manifest_path: str,
    reason: str,
    dry_run: bool,
) -> None:
    """Mark a resource for emergency revocation in the manifest."""
    file_path = Path(manifest_path)
    text = file_path.read_text(encoding="utf-8")

    timestamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    annotation = (
        f"# PANIC-REVOKE: {uid_ref}\n"
        f"# Reason: {reason}\n"
        f"# Timestamp: {timestamp}\n"
        f"# Action required: rotate or delete this resource immediately\n"
    )

    lines = text.splitlines(keepends=True)
    insert_idx: int | None = None
    for index, line in enumerate(lines):
        if uid_ref in line:
            insert_idx = index
            break

    if insert_idx is None:
        click.echo(f"uid_ref {uid_ref!r} not found in manifest", err=True)
        sys.exit(EXIT_GENERIC)

    annotated_text = "".join(lines[:insert_idx] + [annotation] + lines[insert_idx:])

    console = Console()
    if dry_run:
        click.echo(annotation, nl=False)
        console.print(f"[yellow]dry-run: annotation NOT written for {uid_ref}[/yellow]")
        sys.exit(EXIT_OK)

    file_path.write_text(annotated_text, encoding="utf-8")
    console.print(f"[red]Panic revoke annotation added for {uid_ref}[/red]")
    sys.exit(EXIT_OK)
