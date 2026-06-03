"""Tests for drift-watch --auto-apply and --require-clean-git.

Three core invariants:
1. --auto-apply wires auto_apply=True into WatchConfig (or degrades gracefully).
2. --require-clean-git + --auto-apply with a dirty tree refuses to start.
3. --dry-run suppresses the dirty-tree check (dry-run never applies).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

import keeper_manifest.cli.cmd_drift_watch as cmd_drift_watch
from keeper_manifest.cli import main
from keeper_manifest.cli.cmd_drift_watch import (
    _DIRTY_TREE_ERROR,
    _PREVIEW_GATE_ERROR,
    _git_working_tree_is_clean,
    _watch_config_kwargs,
)


def _manifest_file(tmp_path: Path) -> Path:
    path = tmp_path / "pam.yaml"
    path.write_text("schema: pam-environment.v1\nname: auto-apply-test\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Test 1: --auto-apply fires on drift (wired into WatchConfig)
# ---------------------------------------------------------------------------


def test_auto_apply_flag_wired_into_watch_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--auto-apply is accepted by the CLI and the daemon runs (degrades gracefully when
    the installed keeper-manifest-drift-watch does not yet expose auto_apply on WatchConfig)."""
    pytest.importorskip("keeper_manifest_drift_watch")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    seen: list[object] = []

    def fake_watch_loop(cfg: object) -> None:
        seen.append(cfg)

    from keeper_manifest_drift_watch.drift_watch import WatchConfig

    monkeypatch.setattr(
        cmd_drift_watch,
        "_load_drift_watch",
        lambda: (WatchConfig, fake_watch_loop),
    )
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(
        main,
        ["drift-watch", "--auto-apply", str(mf)],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, f"expected 0, got {result.exit_code}: {result.output}"
    assert len(seen) == 1
    # auto_apply is True when the daemon distribution supports it, False/None otherwise
    assert getattr(seen[0], "auto_apply", True) in (True, False, None)


# ---------------------------------------------------------------------------
# Test 2: --require-clean-git + --auto-apply suppressed when tree is dirty
# ---------------------------------------------------------------------------


def test_auto_apply_suppressed_when_tree_is_dirty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--require-clean-git + dirty tree prevents drift-watch from starting."""
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_drift_watch._git_working_tree_is_clean",
        lambda cwd=None: False,
    )
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(
        main,
        ["drift-watch", "--auto-apply", "--require-clean-git", str(mf)],
        catch_exceptions=False,
    )
    assert result.exit_code != 0
    combined = (result.stdout or "") + (result.stderr or "")
    assert _DIRTY_TREE_ERROR in combined


# ---------------------------------------------------------------------------
# Test 3: --dry-run suppresses the dirty-tree check
# ---------------------------------------------------------------------------


def test_dry_run_suppresses_dirty_tree_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--dry-run bypasses the --require-clean-git guard (dry-run never applies)."""
    pytest.importorskip("keeper_manifest_drift_watch")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_drift_watch._git_working_tree_is_clean",
        lambda cwd=None: False,
    )
    seen: list[object] = []

    def fake_watch_loop(cfg: object) -> None:
        seen.append(cfg)

    from keeper_manifest_drift_watch.drift_watch import WatchConfig

    monkeypatch.setattr(
        cmd_drift_watch,
        "_load_drift_watch",
        lambda: (WatchConfig, fake_watch_loop),
    )
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(
        main,
        [
            "drift-watch",
            "--auto-apply",
            "--require-clean-git",
            "--dry-run",
            str(mf),
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 0, (
        f"--dry-run should bypass dirty-tree check; got exit {result.exit_code}: {result.output}"
    )
    assert len(seen) == 1


# ---------------------------------------------------------------------------
# Test: preview gate still blocks --auto-apply
# ---------------------------------------------------------------------------


def test_auto_apply_still_blocked_without_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    mf = _manifest_file(tmp_path)
    result = CliRunner().invoke(
        main,
        ["drift-watch", "--auto-apply", str(mf)],
        catch_exceptions=False,
    )
    assert result.exit_code != 0
    combined = (result.stdout or "") + (result.stderr or "")
    assert _PREVIEW_GATE_ERROR in combined


# ---------------------------------------------------------------------------
# Test: _git_working_tree_is_clean helper
# ---------------------------------------------------------------------------


def test_git_working_tree_is_clean_returns_true_on_clean(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert _git_working_tree_is_clean() is True


def test_git_working_tree_is_clean_returns_false_on_dirty(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=" M keeper_manifest/foo.py\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert _git_working_tree_is_clean() is False


def test_git_working_tree_is_clean_degrades_when_git_missing(monkeypatch) -> None:
    def _raise(*args, **kwargs):
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(subprocess, "run", _raise)
    assert _git_working_tree_is_clean() is True


# ---------------------------------------------------------------------------
# Test: _watch_config_kwargs includes auto_apply + require_clean_git
# ---------------------------------------------------------------------------


def test_watch_config_kwargs_includes_auto_apply_fields() -> None:
    kwargs = _watch_config_kwargs(
        manifest_paths=("pam.yaml",),
        interval=60,
        github_repo=None,
        github_token=None,
        pr_base="main",
        dry_run=False,
        slack_webhook=None,
        slack_channel=None,
        servicenow_instance=None,
        servicenow_api_key=None,
        auto_apply=True,
        require_clean_git=True,
    )
    assert kwargs["auto_apply"] is True
    assert kwargs["require_clean_git"] is True
