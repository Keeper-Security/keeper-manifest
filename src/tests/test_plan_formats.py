"""Markdown plan format tests."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_CHANGES


def _run(args: list[str]):
    return CliRunner().invoke(main, args, catch_exceptions=False)


def test_plan_atlantis_format_contains_table(minimal_manifest_path: Path) -> None:
    result = _run(
        ["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "atlantis"]
    )

    assert result.exit_code == EXIT_CHANGES, result.output
    assert "**Keeper Manifest Plan**" in result.output
    assert "| Resource | Action | Details |" in result.output
    assert "Summary:" in result.output


def test_plan_github_comment_format_contains_details_tag(minimal_manifest_path: Path) -> None:
    result = _run(
        ["plan", str(minimal_manifest_path), "--provider", "mock", "--format", "github-comment"]
    )

    assert result.exit_code == EXIT_CHANGES, result.output
    assert "<details><summary>Keeper Manifest Plan:" in result.output
    assert "</details>" in result.output
