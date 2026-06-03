"""``keeper-manifest pre-commit`` Click group registration."""

from __future__ import annotations

import click

from keeper_manifest.cli._precommit.emit import emit_cmd
from keeper_manifest.cli._precommit.install import install_cmd
from keeper_manifest.cli._precommit.scan import scan_cmd


@click.group("pre-commit")
def precommit_group() -> None:
    """Git pre-commit secret intercept and vault replacement helpers.

    Detects secrets in staged changes, installs a git hook to block
    commits that contain plaintext credentials, and emits keeper-vault.v1
    manifest stanzas so secrets can be rotated into the vault instead.
    """


precommit_group.add_command(scan_cmd)
precommit_group.add_command(install_cmd)
precommit_group.add_command(emit_cmd)
