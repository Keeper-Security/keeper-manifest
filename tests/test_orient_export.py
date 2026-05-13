"""Tests for `keeper-manifest orient` and `keeper-manifest export` CLI commands."""

from __future__ import annotations

from click.testing import CliRunner

from keeper_manifest.cli.main import main

# ── orient ───────────────────────────────────────────────────────────────────


def test_orient_exits_zero() -> None:
    result = CliRunner().invoke(main, ["orient"], catch_exceptions=False)
    assert result.exit_code == 0


def test_orient_mentions_key_commands() -> None:
    result = CliRunner().invoke(main, ["orient"], catch_exceptions=False)
    output = result.output
    for keyword in ("validate", "plan", "apply", "import", "doctor"):
        assert keyword in output, f"orient output missing: {keyword}"


def test_orient_mentions_providers() -> None:
    result = CliRunner().invoke(main, ["orient"], catch_exceptions=False)
    assert "mock" in result.output
    assert "commander" in result.output


def test_orient_mentions_quick_start() -> None:
    result = CliRunner().invoke(main, ["orient"], catch_exceptions=False)
    assert "Quick start" in result.output or "keeper-manifest doctor" in result.output
