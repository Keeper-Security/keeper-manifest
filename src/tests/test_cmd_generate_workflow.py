"""Tests for ``keeper-manifest generate-workflow``."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main


def test_generate_github_workflow_creates_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(
        main, ["generate-workflow", "--platform", "github", "--manifest", "config/vault.yaml"]
    )

    assert result.exit_code == 0, result.output
    workflow = tmp_path / ".github" / "workflows" / "keeper-drift-check.yml"
    assert workflow.is_file()
    text = workflow.read_text(encoding="utf-8")
    assert "Keeper Manifest Drift Check" in text
    assert "keeper-manifest ci-check config/vault.yaml --provider commander" in text
    assert "KEEPER_DECLARATIVE_FOLDER" in text
    assert "pull_request" not in text


def test_generate_gitlab_workflow_creates_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(
        main, ["generate-workflow", "--platform", "gitlab", "--manifest", "config/vault.yaml"]
    )

    assert result.exit_code == 0, result.output
    workflow = tmp_path / ".gitlab-ci.yml"
    assert workflow.is_file()
    text = workflow.read_text(encoding="utf-8")
    assert "keeper-drift-check:" in text
    assert "keeper-manifest ci-check config/vault.yaml --provider commander" in text
    assert "KEEPER_DECLARATIVE_FOLDER" in text


def test_generate_workflow_dry_run_prints_to_stdout(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(
        main,
        [
            "generate-workflow",
            "--platform",
            "github",
            "--manifest",
            "config/vault.yaml",
            "--dry-run",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Keeper Manifest Drift Check" in result.output
    assert not (tmp_path / ".github" / "workflows" / "keeper-drift-check.yml").exists()


def test_generate_workflow_requires_explicit_manifest_and_pinned_scope(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["generate-workflow", "--platform", "github"])
    assert result.exit_code != 0
    assert not (tmp_path / ".github/workflows/keeper-drift-check.yml").exists()


def test_generate_workflow_rejects_untrusted_manifest_path_syntax(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for path in (
        "../vault.yaml",
        "vault.yaml\nrun: echo unsafe",
        "/tmp/vault.yaml",
        "--help",
        "-unsafe.yaml",
    ):
        result = CliRunner().invoke(
            main, ["generate-workflow", "--platform", "github", f"--manifest={path}"]
        )
        assert result.exit_code != 0
    assert not (tmp_path / ".github/workflows/keeper-drift-check.yml").exists()


@pytest.mark.parametrize("platform", ["github", "gitlab", "circleci"])
def test_generated_credentialed_workflows_pin_scope_and_use_scoped_ksm(platform: str) -> None:
    result = CliRunner().invoke(
        main,
        [
            "generate-workflow",
            "--platform",
            platform,
            "--manifest",
            "manifests/owned.yaml",
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "manifests/owned.yaml" in result.output
    assert "KEEPER_DECLARATIVE_FOLDER" in result.output
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" in result.output
    assert "KEEPER_MANIFEST_LOGIN_HELPER" in result.output
    assert "umask 077" in result.output
    assert "KSM_CONFIG" in result.output
    assert "KEEPER_PASSWORD" not in result.output
    assert "pull_request" not in result.output
    assert (
        "pip install --isolated --only-binary=:all: --require-hashes -r keeper-manifest-requirements.lock"
        in result.output
    )
    assert "pip install keeper-manifest" not in result.output
    if platform == "github":
        assert "actions/checkout@v" not in result.output
        assert "actions/setup-python@v" not in result.output
        assert "github.ref_protected" in result.output
    elif platform == "circleci":
        assert "CIRCLE_PULL_REQUEST" in result.output
        assert "context:" in result.output


def test_checked_in_ci_example_uses_scoped_credentials_and_hash_lock() -> None:
    example = Path(__file__).resolve().parents[2] / "examples/ci/github-actions.yml"
    text = example.read_text(encoding="utf-8")
    assert "KEEPER_PASSWORD" not in text
    assert "pull_request:" not in text
    assert "pip install --require-hashes -r keeper-manifest-requirements.lock" in text
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" in text
    assert "KEEPER_DECLARATIVE_FOLDER" in text
    assert "github.ref_protected" in text
