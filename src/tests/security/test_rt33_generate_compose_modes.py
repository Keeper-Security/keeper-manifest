"""Regression tests for RT-33 (generate-compose owner-only file modes under umask 000)."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")


def _write_manifest(path: Path) -> None:
    path.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: db\n"
        "    type: login\n"
        "    title: DB\n"
        "    fields:\n"
        "      - type: password\n"
        "        env_var: DATABASE_PASSWORD\n"
        "        password_ksm_ref: UID_DB:password\n",
        encoding="utf-8",
    )


@posix_only
def test_rt33_generate_compose_enforces_owner_only_modes_under_zero_umask(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "out" / "docker-compose.override.yml"
    script = output.parent / "inject-secrets.sh"
    _write_manifest(manifest)

    old_umask = os.umask(0o000)
    try:
        result = CliRunner().invoke(
            main,
            ["generate-compose", "--manifest", str(manifest), "--output", str(output)],
        )
    finally:
        os.umask(old_umask)

    assert result.exit_code == 0, result.output
    override_mode = stat.S_IMODE(output.stat().st_mode)
    script_mode = stat.S_IMODE(script.stat().st_mode)
    assert override_mode == 0o600
    assert (override_mode & 0o077) == 0
    assert script_mode == 0o600
    assert (script_mode & 0o177) == 0


@posix_only
def test_rt33_generate_compose_refuses_symlink_targets(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    victim = tmp_path / "victim"
    victim.write_text("KEEP\n", encoding="utf-8")
    output = tmp_path / "docker-compose.override.yml"
    output.symlink_to(victim)
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        ["generate-compose", "--manifest", str(manifest), "--output", str(output)],
    )
    assert result.exit_code != 0
    assert victim.read_text(encoding="utf-8") == "KEEP\n"
