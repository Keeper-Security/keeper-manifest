"""Tests for ``keeper-manifest generate-compose``."""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main


def _write_manifest(path: Path) -> None:
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: db
    type: login
    title: DB
    fields:
      - type: password
        env_var: DATABASE_PASSWORD
        password_ksm_ref: UID_DB:password
  - uid_ref: api
    type: login
    title: API
    custom:
      - type: secret
        label: API key
        env_var: API_KEY
        value_ksm_ref: UID_API:secret:API key
""",
        encoding="utf-8",
    )


def test_generate_compose_creates_override_file(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "docker-compose.override.yml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        [
            "generate-compose",
            "--manifest",
            str(manifest),
            "--service",
            "web",
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    data = yaml.safe_load(output.read_text(encoding="utf-8"))
    assert data["services"]["web"]["environment"] == {
        "API_KEY": "${API_KEY}",
        "DATABASE_PASSWORD": "${DATABASE_PASSWORD}",
    }


def test_generate_compose_inject_script_is_executable(tmp_path: Path) -> None:
    manifest = tmp_path / "vault.yaml"
    output = tmp_path / "docker-compose.override.yml"
    _write_manifest(manifest)

    result = CliRunner().invoke(
        main,
        ["generate-compose", "--manifest", str(manifest), "--output", str(output)],
    )

    assert result.exit_code == 0, result.output
    script = tmp_path / "inject-secrets.sh"
    assert script.is_file()
    assert os.access(script, os.X_OK)
    assert 'eval "$(keeper-manifest env --export)"' in script.read_text(encoding="utf-8")
