"""Tests for ``keeper-manifest migrate from-aws``."""

from __future__ import annotations

import builtins
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main


def test_from_aws_mock_generates_manifest(tmp_path: Path) -> None:
    out = tmp_path / "aws"

    result = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-aws",
            "--mock",
            "--allow-plaintext-output",
            "--output",
            str(out),
        ],
    )

    assert result.exit_code == 0, result.output
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert manifest["schema"] == "keeper-vault.v1"
    assert {record["uid_ref"] for record in manifest["records"]} >= {
        "aws.ssm.app.db_password",
        "aws.secretsmanager.prod.api_key",
    }
    assert (out / "uid-map.yaml").read_text(encoding="utf-8").count("PASTE_UID_HERE") >= 2
    assert "AWS" in (out / "MIGRATION-GUIDE.md").read_text(encoding="utf-8")


def test_from_aws_dry_run_prints_without_writing(tmp_path: Path) -> None:
    out = tmp_path / "aws"

    result = CliRunner().invoke(
        main,
        ["migrate", "from-aws", "--mock", "--dry-run", "--output", str(out)],
    )

    assert result.exit_code == 0, result.output
    assert "aws.ssm.app.db_password" in result.output
    assert not out.exists()


def test_from_aws_requires_boto3(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.core import CapabilityError
    from keeper_manifest.migrate.from_aws import discover_aws_secrets

    real_import = builtins.__import__

    def fake_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "boto3":
            raise ImportError("no boto3")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    with pytest.raises(CapabilityError, match="boto3 required"):
        discover_aws_secrets("us-east-1")
