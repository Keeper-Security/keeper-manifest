"""BUG-35: plan warns when mock provider skips live discovery."""

from __future__ import annotations

import importlib
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli import main as cli_main
from keeper_manifest.core.planner import Plan

_WARNING_TEXT = "Running with mock provider"


def _manifest_path(tmp_path: Path) -> Path:
    path = tmp_path / "manifest.yaml"
    path.write_text("schema: pam-environment.v1\nname: bug35\n", encoding="utf-8")
    return path


def _stub_plan(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # Import the module directly; keeper_manifest.cli exports the Click command.
    main_module = importlib.import_module("keeper_manifest.cli.main")

    monkeypatch.setattr(main_module, "_build_plan", lambda *_args, **_kwargs: Plan("bug35"))


def test_plan_mock_emits_warning(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _stub_plan(monkeypatch)
    manifest = _manifest_path(tmp_path)

    result = CliRunner().invoke(
        cli_main,
        ["plan", str(manifest), "--provider", "mock"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0
    assert _WARNING_TEXT in result.stderr
    assert "discovery is skipped" in result.stderr
    assert "Pass --provider commander" in result.stderr


def test_plan_commander_no_warning(monkeypatch, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    _stub_plan(monkeypatch)
    manifest = _manifest_path(tmp_path)

    result = CliRunner().invoke(
        cli_main,
        ["plan", str(manifest), "--provider", "commander"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0
    assert _WARNING_TEXT not in result.stderr
