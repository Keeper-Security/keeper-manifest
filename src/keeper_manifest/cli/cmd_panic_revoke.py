"""Deprecated command stub refusing comment-only revocation annotations."""

from __future__ import annotations

import sys

import click

EXIT_REFUSED = 1


@click.command("panic-revoke")
@click.argument("uid_ref")
@click.option(
    "--manifest",
    "manifest_path",
    required=True,
    type=click.Path(exists=False),
    help="Manifest file (no longer modified).",
)
@click.option("--reason", required=True, help="Reason for revocation.")
@click.option("--dry-run", is_flag=True, default=False)
def panic_revoke(
    uid_ref: str,
    manifest_path: str,
    reason: str,
    dry_run: bool,
) -> None:
    """Refuse comment-only revocation annotations and direct operators to real rotation."""
    del uid_ref, manifest_path, reason, dry_run
    click.echo(
        "Refused: 'panic-revoke' is deprecated and no longer writes manifest comments "
        "because comments do not revoke credentials. Use Keeper Commander directly: "
        "'keeper pam action rotate -r <uid>' to rotate secrets or "
        "'keeper enterprise-user --lock <email>' to lock an account.",
        err=True,
    )
    sys.exit(EXIT_REFUSED)
