"""CLI integration tests for `keeper-manifest run`.

Uses Click's test runner and the ``--dry-run`` flag so ``os.execvpe`` is
never invoked during testing.  Env injection is verified by checking the
dry-run JSON output.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main

_MINIMAL_MANIFEST = textwrap.dedent("""\
    schema: ai-token.v1
    name: ci-bot
    version: "1"
    manager: keeper-manifest
    tokens:
      - name: ci-bot
        agent_uid_ref: nhi.ci-bot
        ttl_seconds: 300
        resources:
          - uid_ref: rec.build-secrets
            scope: read
""")


@pytest.fixture()
def manifest_file(tmp_path: Path) -> Path:
    p = tmp_path / "ci-bot.yaml"
    p.write_text(_MINIMAL_MANIFEST, encoding="utf-8")
    return p


def test_run_dry_run_exits_zero(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--dry-run",
            "--",
            "npm",
            "test",
        ],
    )
    assert result.exit_code == 0, result.output
    block = json.loads(result.output)
    assert block["dry_run"] is True
    assert block["identity_id"] == "ci-bot"
    assert block["child_argv"] == ["npm", "test"]


def test_run_dry_run_scope_resolved(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--dry-run",
            "--",
            "make",
            "build",
        ],
    )
    assert result.exit_code == 0, result.output
    block = json.loads(result.output)
    assert "rec.build-secrets" in block["scope_resolved"]


def test_run_dry_run_max_seconds(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--max-seconds",
            "120",
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code == 0, result.output
    block = json.loads(result.output)
    assert block["effective_ttl_seconds"] == 120


def test_run_dry_run_max_seconds_exceeds_ttl(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "ci-bot",
            "--manifest",
            str(manifest_file),
            "--max-seconds",
            "9999",
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code != 0
    assert "exceeds" in result.output.lower() or "error" in result.output.lower()


def test_run_missing_identity_flag(manifest_file: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--manifest",
            str(manifest_file),
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code != 0


def test_run_wrong_schema_manifest(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema: keeper-vault.v1\nname: bad\n")
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "run",
            "--identity",
            "bad",
            "--manifest",
            str(bad),
            "--dry-run",
            "--",
            "true",
        ],
    )
    assert result.exit_code != 0
    assert "ai-token.v1" in result.output


def test_run_command_is_registered() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["run", "--help"])
    assert result.exit_code == 0
    assert "--identity" in result.output
    assert "--dry-run" in result.output
