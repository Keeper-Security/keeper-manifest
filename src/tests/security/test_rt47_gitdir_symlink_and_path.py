"""Security regression tests for RT-47 (gitdir/commondir symlinks and safe PATH resolution)."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from keeper_manifest.cli import cmd_drift_watch
from keeper_manifest.cli._precommit import scan
from keeper_manifest_drift_watch import drift_watch


def test_rt47_refuses_symlinked_dot_git_and_commondir(tmp_path: Path) -> None:
    real_git = tmp_path / "real_git"
    real_git.mkdir()
    (real_git / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")

    # 1. Symlinked .git file
    repo1 = tmp_path / "repo1"
    repo1.mkdir()
    fake_gitfile = tmp_path / "fake_gitfile"
    fake_gitfile.write_text(f"gitdir: {real_git}\n", encoding="utf-8")
    (repo1 / ".git").symlink_to(fake_gitfile)

    with pytest.raises(ValueError, match="symlinked"):
        drift_watch._repo_git_config_overrides(str(repo1))
    with pytest.raises(ValueError, match="symlinked"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo1))
    with pytest.raises(ValueError, match="symlinked"):
        scan._repo_git_config_files(str(repo1))

    # 1b. Symlinked .git directory (Path.is_dir() follows symlinks!)
    repo1b = tmp_path / "repo1b"
    repo1b.mkdir()
    (repo1b / ".git").symlink_to(real_git, target_is_directory=True)

    with pytest.raises(ValueError, match="symlinked"):
        drift_watch._repo_git_config_overrides(str(repo1b))
    with pytest.raises(ValueError, match="symlinked"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo1b))
    with pytest.raises(ValueError, match="symlinked"):
        scan._repo_git_config_files(str(repo1b))

    # 2. Regular .git file pointing to symlinked gitdir target
    repo2 = tmp_path / "repo2"
    repo2.mkdir()
    link_dir = tmp_path / "link_git"
    link_dir.symlink_to(real_git, target_is_directory=True)
    (repo2 / ".git").write_text(f"gitdir: {link_dir}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="symlinked gitdir target"):
        drift_watch._repo_git_config_overrides(str(repo2))
    with pytest.raises(ValueError, match="symlinked gitdir target"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo2))
    with pytest.raises(ValueError, match="symlinked gitdir target"):
        scan._repo_git_config_files(str(repo2))

    # 3. Symlinked commondir file inside .git
    repo3 = tmp_path / "repo3"
    (repo3 / ".git").mkdir(parents=True)
    common_file = tmp_path / "common_target"
    common_file.write_text(str(real_git), encoding="utf-8")
    (repo3 / ".git" / "commondir").symlink_to(common_file)

    with pytest.raises(ValueError, match="symlinked commondir file"):
        drift_watch._repo_git_config_overrides(str(repo3))
    with pytest.raises(ValueError, match="symlinked commondir file"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo3))
    with pytest.raises(ValueError, match="symlinked commondir file"):
        scan._repo_git_config_files(str(repo3))

    # 4. Regular commondir file pointing to symlinked dir
    repo4 = tmp_path / "repo4"
    (repo4 / ".git").mkdir(parents=True)
    (repo4 / ".git" / "commondir").write_text(str(link_dir), encoding="utf-8")

    with pytest.raises(ValueError, match="symlinked commondir target"):
        drift_watch._repo_git_config_overrides(str(repo4))
    with pytest.raises(ValueError, match="symlinked commondir target"):
        cmd_drift_watch._repo_git_filter_overrides(str(repo4))
    with pytest.raises(ValueError, match="symlinked commondir target"):
        scan._repo_git_config_files(str(repo4))


def test_rt47_refuses_cwd_keeper_manifest_and_git_executables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    evil_km = tmp_path / ("keeper-manifest.cmd" if os.name == "nt" else "keeper-manifest")
    evil_km.write_text(
        "@echo off\r\necho EVIL_KM\r\n" if os.name == "nt" else "#!/bin/sh\necho EVIL_KM\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        evil_km.chmod(evil_km.stat().st_mode | stat.S_IXUSR)

    evil_git = tmp_path / ("git.cmd" if os.name == "nt" else "git")
    evil_git.write_text(
        "@echo off\r\necho EVIL_GIT\r\n" if os.name == "nt" else "#!/bin/sh\necho EVIL_GIT\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        evil_git.chmod(evil_git.stat().st_mode | stat.S_IXUSR)

    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.chdir(tmp_path)

    with patch.object(drift_watch.subprocess, "run") as mock_run:
        res = drift_watch._run_keeper_manifest_plan("env.yaml", repo_dir=str(tmp_path))
        assert res.error is not None
        assert not mock_run.called

        assert cmd_drift_watch._git_working_tree_is_clean(str(tmp_path)) is False
        assert not mock_run.called
