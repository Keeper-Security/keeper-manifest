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
    """--auto-apply fails closed at CLI because watch_loop does not implement it yet."""
    pytest.importorskip("keeper_manifest_drift_watch")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    monkeypatch.setattr(cmd_drift_watch, "_git_working_tree_is_clean", lambda cwd=None: True)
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
    assert result.exit_code != 0
    assert "not implemented" in ((result.stdout or "") + (result.stderr or ""))
    assert seen == []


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
    """--dry-run bypasses the --require-clean-git dirty-tree guard (still fails closed on unimplemented --auto-apply)."""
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
    combined = (result.stdout or "") + (result.stderr or "")
    assert _DIRTY_TREE_ERROR not in combined
    assert result.exit_code != 0
    assert "not implemented" in combined
    assert seen == []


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
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert _git_working_tree_is_clean() is True


def test_git_working_tree_is_clean_returns_false_on_dirty(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(
            cmd, 0, stdout=b" M keeper_manifest/foo.py\n", stderr=b""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert _git_working_tree_is_clean() is False


def test_git_working_tree_is_not_clean_when_git_missing(monkeypatch) -> None:
    def _raise(*args, **kwargs):
        raise FileNotFoundError("git not found")

    monkeypatch.setattr(subprocess, "run", _raise)
    assert _git_working_tree_is_clean() is False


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


def test_require_clean_git_defaults_true_and_help_is_accurate() -> None:
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd

    defaults = _watch_config_kwargs(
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
    )
    assert defaults["require_clean_git"] is True

    param = next(p for p in drift_watch_cmd.params if p.name == "require_clean_git")
    assert param.default is True
    assert param.help is not None
    assert "--dry-run" in param.help
    assert "Has no effect unless --auto-apply" not in param.help


# ---------------------------------------------------------------------------
# KM-27 Stage 1 RED: persisted/tampered state never grants apply or bypasses 3A lock
# ---------------------------------------------------------------------------


def test_tampered_or_corrupt_persisted_state_never_authorizes_auto_apply_or_bypasses_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    from unittest.mock import patch

    pytest.importorskip("keeper_manifest_drift_watch")
    from keeper_manifest.core.lock import FileLock
    from keeper_manifest_drift_watch.drift_watch import DriftResult, WatchConfig, watch_loop

    mf = tmp_path / "vault.yaml"
    mf.write_text(
        "schema: keeper-vault.v1\nname: lock-bound-vault\nrecords: []\n",
        encoding="utf-8",
    )

    state_path = tmp_path / "tampered-state.json"
    state_path.write_text(
        json.dumps(
            {
                "schema": "keeper-drift-watch-state.v1",
                "healthy": True,
                "auto_apply": True,
                "dry_run": False,
                "require_clean_git": False,
                "manifests": {},
            }
        ),
        encoding="utf-8",
    )
    state_path.chmod(0o600)

    # 1. Tampered state file must NOT flip WatchConfig.auto_apply or trigger apply subprocesses.
    cfg = WatchConfig(
        manifest_paths=[str(mf)],
        poll_interval_seconds=10,
        auto_apply=False,
        dry_run=True,
        state_file=str(state_path),
    )
    assert getattr(cfg, "state_file", None) == str(state_path)
    assert cfg.auto_apply is False

    apply_invocations: list[list[str]] = []
    real_run = subprocess.run

    def _spy_subprocess_run(cmd, *args, **kwargs):
        if isinstance(cmd, list) and "apply" in cmd:
            apply_invocations.append(list(cmd))
        return real_run(cmd, *args, **kwargs)

    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan",
            return_value=DriftResult(
                manifest_path=str(mf),
                has_drift=True,
                plan_summary={"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
            ),
        ),
        patch("subprocess.run", side_effect=_spy_subprocess_run),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)

    assert apply_invocations == []

    # 2. Corrupt state file + dirty tree still refuses --auto-apply --require-clean-git at CLI gate.
    corrupt_state = tmp_path / "corrupt-state.json"
    corrupt_state.write_text("{truncated", encoding="utf-8")
    corrupt_state.chmod(0o600)
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    monkeypatch.setattr(
        "keeper_manifest.cli.cmd_drift_watch._git_working_tree_is_clean",
        lambda cwd=None: False,
    )
    dirty_res = CliRunner().invoke(
        main,
        [
            "drift-watch",
            "--state-file",
            str(corrupt_state),
            "--auto-apply",
            "--require-clean-git",
            str(mf),
        ],
        catch_exceptions=False,
    )
    assert dirty_res.exit_code != 0
    assert _DIRTY_TREE_ERROR in ((dirty_res.stdout or "") + (dirty_res.stderr or ""))

    # 3. Canonical CLI apply route remains gated by Slice 3A original-source FileLock.
    held_lock = FileLock(str(mf))
    held_lock.acquire()
    try:
        locked_apply = CliRunner().invoke(
            main,
            ["apply", str(mf), "--provider", "mock", "--yes"],
        )
        assert locked_apply.exit_code != 0
    finally:
        held_lock.release()
