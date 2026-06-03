"""Tests for ``keeper-manifest generate-workflow``."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main


def test_generate_github_workflow_creates_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, ["generate-workflow", "--platform", "github"])

    assert result.exit_code == 0, result.output
    workflow = tmp_path / ".github" / "workflows" / "keeper-drift-check.yml"
    assert workflow.is_file()
    text = workflow.read_text(encoding="utf-8")
    assert "Keeper Manifest Drift Check" in text
    assert "keeper-manifest ci-check --provider commander" in text


def test_generate_gitlab_workflow_creates_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, ["generate-workflow", "--platform", "gitlab"])

    assert result.exit_code == 0, result.output
    workflow = tmp_path / ".gitlab-ci.yml"
    assert workflow.is_file()
    text = workflow.read_text(encoding="utf-8")
    assert "keeper-drift-check:" in text
    assert "keeper-manifest ci-check --provider commander" in text


def test_generate_workflow_dry_run_prints_to_stdout(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(
        main,
        ["generate-workflow", "--platform", "github", "--dry-run"],
    )

    assert result.exit_code == 0, result.output
    assert "Keeper Manifest Drift Check" in result.output
    assert not (tmp_path / ".github" / "workflows" / "keeper-drift-check.yml").exists()
