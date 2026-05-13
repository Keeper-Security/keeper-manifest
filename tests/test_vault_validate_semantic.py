"""Vault semantic validation coverage."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_REF, EXIT_SCHEMA


def test_validate_vault_rejects_duplicate_field_labels(tmp_path: Path) -> None:
    path = tmp_path / "vault-duplicate-labels.yaml"
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: vault.login.dup
    type: login
    title: Dup Label Login
    fields:
      - type: login
        label: Account
        value: ["alice@example.com"]
      - type: text
        label: Account
        value: ["prod"]
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["validate", str(path)], catch_exceptions=False)

    assert result.exit_code == EXIT_SCHEMA
    assert (
        "record 'Dup Label Login': duplicate field labels: Account. Rename fields to unique labels."
    ) in result.output


def test_validate_vault_accepts_valid_record(tmp_path: Path) -> None:
    path = tmp_path / "vault-valid.yaml"
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: vault.login.a
    type: login
    title: Valid Login
    fields:
      - type: login
        label: Username
        value: ["alice@example.com"]
      - type: password
        label: Password
        value: ["s3cr3t"]
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["validate", str(path)], catch_exceptions=False)

    assert result.exit_code == 0
    assert "ok" in result.output.lower()


def test_validate_vault_rejects_duplicate_record_uid_refs(tmp_path: Path) -> None:
    path = tmp_path / "vault-dup-uid.yaml"
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: vault.login.x
    type: login
    title: Login A
    fields:
      - type: login
        label: Username
        value: ["a@example.com"]
  - uid_ref: vault.login.x
    type: login
    title: Login B
    fields:
      - type: login
        label: Username
        value: ["b@example.com"]
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["validate", str(path)], catch_exceptions=False)

    assert result.exit_code == EXIT_REF
    assert "vault.login.x" in result.output


def test_validate_vault_empty_records_is_ok(tmp_path: Path) -> None:
    path = tmp_path / "vault-empty.yaml"
    path.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    result = CliRunner().invoke(main, ["validate", str(path)], catch_exceptions=False)

    assert result.exit_code == 0


def test_validate_vault_rejects_record_without_type(tmp_path: Path) -> None:
    """records[].type is required JSON Schema glue for Keeper record semantics."""
    path = tmp_path / "vault-no-type.yaml"
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: vault.login.nt
    title: Missing Type Login
    fields:
      - type: login
        label: Username
        value: ["alice@example.com"]
""".strip(),
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["validate", str(path)], catch_exceptions=False)

    assert result.exit_code == EXIT_SCHEMA
    assert "records/0/type" in result.output


def test_validate_vault_rejects_empty_uid_ref(tmp_path: Path) -> None:
    """uid_ref must be a non-empty string for deterministic identity."""
    path = tmp_path / "vault-empty-ref.yaml"
    path.write_text(
        """
schema: keeper-vault.v1
records:
  - uid_ref: ""
    type: login
    title: Empty Ref Login
    fields:
      - type: login
        label: Username
        value: ["alice@example.com"]
""".strip(),
        encoding="utf-8",
    )

    result = CliRunner().invoke(main, ["validate", str(path)], catch_exceptions=False)

    assert result.exit_code == EXIT_SCHEMA
    assert "non-empty" in result.output.lower()
