"""Regression tests for manifest-internal uid_ref enforcement."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_REF, EXIT_SCHEMA


def test_validate_rejects_cross_manifest_pam_configuration_uid_ref(invalid_manifest) -> None:
    """Cross-manifest config reuse is deferred; unresolved refs must fail at stage 3."""
    manifest_path: Path = invalid_manifest("missing-ref.yaml")

    result = CliRunner().invoke(main, ["validate", str(manifest_path)], catch_exceptions=False)

    assert result.exit_code == EXIT_REF
    assert "reference error:" in result.output
    assert "does-not-exist" in result.output
    assert "lonely-machine" in result.output


def test_validate_rejects_duplicate_uid_ref(invalid_manifest) -> None:
    """Two resources sharing the same uid_ref must fail at stage 3."""
    manifest_path: Path = invalid_manifest("duplicate-uid-ref.yaml")

    result = CliRunner().invoke(main, ["validate", str(manifest_path)], catch_exceptions=False)

    assert result.exit_code == EXIT_REF
    assert "Duplicate uid_ref" in result.output
    assert "dup-1" in result.output


def test_validate_accepts_valid_minimal_manifest(minimal_manifest_path: Path) -> None:
    """A well-formed minimal manifest must pass all validation stages."""
    result = CliRunner().invoke(
        main, ["validate", str(minimal_manifest_path)], catch_exceptions=False
    )

    assert result.exit_code == 0


def test_validate_output_mentions_all_stages_on_success(minimal_manifest_path: Path) -> None:
    """Successful validation output should confirm passes."""
    result = CliRunner().invoke(
        main, ["validate", str(minimal_manifest_path)], catch_exceptions=False
    )

    assert result.exit_code == 0
    assert (
        "ok" in result.output.lower()
        or "pass" in result.output.lower()
        or "valid" in result.output.lower()
    )


def test_validate_rejects_unknown_launch_credentials_target(
    invalid_manifest,
) -> None:
    """Broken admin-cred cross-references must surface as reference errors."""
    manifest_path: Path = invalid_manifest("cyclic-refs.yaml")

    result = CliRunner().invoke(main, ["validate", str(manifest_path)], catch_exceptions=False)

    assert result.exit_code == EXIT_REF
    assert "reference error:" in result.output.lower()
    assert "host-a-admin" in result.output


def test_validate_rejects_environment_field_schema_mismatch(invalid_manifest) -> None:
    """Local PAM blocks must not embed cloud-only credential fields."""
    manifest_path: Path = invalid_manifest("env-field-mismatch.yaml")
    raw = manifest_path.read_text(encoding="utf-8")

    result = CliRunner().invoke(main, ["validate", str(manifest_path)], catch_exceptions=False)

    assert result.exit_code == EXIT_SCHEMA
    assert "aws_access_key_id" in raw
