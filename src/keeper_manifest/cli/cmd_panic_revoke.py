"""Emergency manifest annotation command."""

from __future__ import annotations

import datetime
import re
import sys
from pathlib import Path

import click
from rich.console import Console

from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.migrate.output import reject_symlink_path

EXIT_OK = 0
EXIT_GENERIC = 1


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or ch in ("\u0085", "\u2028", "\u2029") for ch in value
    )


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
    if _has_control_chars(uid_ref) or _has_control_chars(reason):
        click.echo("uid_ref and reason must not contain newlines or control characters", err=True)
        sys.exit(EXIT_GENERIC)

    file_path = Path(manifest_path)
    if file_path.suffix.casefold() == ".json":
        click.echo("panic-revoke does not support JSON manifests (YAML comments only)", err=True)
        sys.exit(EXIT_GENERIC)
    try:
        reject_symlink_path(file_path)
    except ValueError as exc:
        click.echo(str(exc), err=True)
        sys.exit(EXIT_GENERIC)

    text = file_path.read_text(encoding="utf-8")

    timestamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    annotation = (
        f"# PANIC-REVOKE: {uid_ref}\n"
        f"# Reason: {reason}\n"
        f"# Timestamp: {timestamp}\n"
        f"# Action required: rotate or delete this resource immediately\n"
    )

    uid_pattern = re.compile(
        r"^\s*-?\s*uid_ref\s*:\s*['\"]?" + re.escape(uid_ref) + r"['\"]?\s*(?:#.*)?$"
    )
    lines = text.splitlines(keepends=True)
    insert_idx: int | None = None
    for index, line in enumerate(lines):
        if uid_pattern.match(line.rstrip("\r\n")):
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

    atomic_write_text(file_path, annotated_text, mode=0o600)
    console.print(f"[red]Panic revoke annotation added for {uid_ref}[/red]")
    sys.exit(EXIT_OK)
