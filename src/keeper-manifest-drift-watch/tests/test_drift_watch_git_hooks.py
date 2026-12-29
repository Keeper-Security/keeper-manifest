"""Real local-Git hardening tests for drift-watch Git subprocess execution."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

pytest.importorskip("keeper_manifest_drift_watch.drift_watch")

import keeper_manifest.cli.cmd_drift_watch as cmd_drift_watch

from keeper_manifest_drift_watch import drift_watch
from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    _create_and_push_branch,
    _open_github_pr,
    _safe_git_hooks_dir,
    _validate_git_branch_name,
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX shell hook/fsmonitor fixture scripts require Unix execution semantics",
)

_TOKEN_CANARY = "LOCAL_TOKEN_CANARY_4e6d"  # pragma: allowlist secret
_GH_CANARY = "LOCAL_GH_CANARY_9a1b"  # pragma: allowlist secret


def _write_executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _install_hook_scripts(hooks_dir: Path, marker_file: Path, *, prefix: str) -> None:
    hooks_dir.mkdir(parents=True, exist_ok=True)
    for hook_name in ("pre-commit", "post-checkout", "pre-push"):
        _write_executable(
            hooks_dir / hook_name,
            f"""#!/bin/sh
printf '%s:%s:%s:%s\\n' "{prefix}" "{hook_name}" "${{GITHUB_TOKEN:-}}" "${{GH_TOKEN:-}}" >> "{marker_file}"
exit 0
""",
        )


def _install_fsmonitor_script(script_path: Path, marker_file: Path) -> None:
    _write_executable(
        script_path,
        f"""#!/bin/sh
printf 'fsmonitor:%s:%s\\n' "${{GITHUB_TOKEN:-}}" "${{GH_TOKEN:-}}" >> "{marker_file}"
exit 0
""",
    )


def _init_local_repo_with_remote(tmp_path: Path) -> tuple[Path, Path]:
    """Create a real local Git repository and bare origin remote (100% offline)."""
    remote_dir = tmp_path / "remote.git"
    repo_dir = tmp_path / "repo"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(remote_dir)], check=True)
    subprocess.run(["git", "init", "-b", "main", str(repo_dir)], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test User"], check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "remote", "add", "origin", str(remote_dir)],
        check=True,
    )
    manifest = repo_dir / "manifest.yaml"
    manifest.write_text("schema: pam-environment.v1\nname: test\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "manifest.yaml"], check=True)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", "initial commit"],
        check=True,
    )
    subprocess.run(["git", "-C", str(repo_dir), "push", "-u", "origin", "main"], check=True)
    return repo_dir, remote_dir


def _git_subcommand(argv: list[str]) -> str:
    """Extract the Git subcommand from a hardened argv starting with ``git``."""
    idx = 1
    while idx < len(argv):
        token = argv[idx]
        if token == "-c":
            idx += 2
            continue
        if token.startswith("-"):
            idx += 1
            continue
        return token
    return ""


def _assert_safe_git_prefix(argv: list[str]) -> None:
    assert os.path.isabs(argv[0]) and Path(argv[0]).name == "git"
    assert argv[1] == "--no-pager"
    assert argv[2] == "-c"
    assert argv[3].startswith("core.hooksPath=")
    assert argv[4] == "-c"
    assert argv[5] == "core.fsmonitor=false"


def test_safe_git_hooks_dir_is_empty_0700_and_cleaned_up() -> None:
    with _safe_git_hooks_dir() as hooks_dir:
        path = Path(hooks_dir)
        assert path.is_dir()
        assert list(path.iterdir()) == []
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert not Path(hooks_dir).exists()


@pytest.mark.parametrize("use_custom_hooks_path", [False, True])
def test_drift_watch_git_disables_hooks_fsmonitor_and_scopes_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_custom_hooks_path: bool,
) -> None:
    repo_dir, remote_dir = _init_local_repo_with_remote(tmp_path)
    hook_marker = tmp_path / "hook-canary.log"
    fsmonitor_marker = tmp_path / "fsmonitor-canary.log"
    fsmonitor_script = tmp_path / "fsmonitor.sh"
    _install_fsmonitor_script(fsmonitor_script, fsmonitor_marker)
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "core.fsmonitor", str(fsmonitor_script)],
        check=True,
    )

    # Always install hooks under .git/hooks; optionally also set core.hooksPath.
    _install_hook_scripts(repo_dir / ".git" / "hooks", hook_marker, prefix="dotgit")
    if use_custom_hooks_path:
        custom_hooks = tmp_path / "custom-hooks"
        _install_hook_scripts(custom_hooks, hook_marker, prefix="custom")
        subprocess.run(
            ["git", "-C", str(repo_dir), "config", "core.hooksPath", str(custom_hooks)],
            check=True,
        )

    monkeypatch.setenv("GITHUB_TOKEN", _TOKEN_CANARY)
    monkeypatch.setenv("GH_TOKEN", _GH_CANARY)

    real_run = subprocess.run
    captured: list[tuple[list[str], dict[str, str] | None]] = []

    def _spy_run(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        argv = list(cmd)
        env_raw = kwargs.get("env")
        env_copy = dict(env_raw) if isinstance(env_raw, dict) else None
        captured.append((argv, env_copy))
        return real_run(cmd, *args, **kwargs)

    branch_name = "drift/test-hardening"
    manifest_path = str(repo_dir / "manifest.yaml")
    with (
        patch.object(drift_watch.subprocess, "run", side_effect=_spy_run),
        patch.object(cmd_drift_watch.subprocess, "run", side_effect=_spy_run),
    ):
        assert _validate_git_branch_name(branch_name, repo_dir=str(repo_dir)) is True
        assert (
            _create_and_push_branch(
                branch_name,
                manifest_path,
                {"GITHUB_TOKEN": _TOKEN_CANARY, "GH_TOKEN": _GH_CANARY},
                "main",
                repo_dir=str(repo_dir),
            )
            is True
        )
        assert drift_watch._git_working_tree_is_clean(cwd=str(repo_dir)) is True
        assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(repo_dir)) is True

    # No hook or fsmonitor canary may have been written.
    assert not hook_marker.exists()
    assert not fsmonitor_marker.exists()

    # Branch was genuinely pushed to the local bare remote and repo restored to main.
    remote_ref = subprocess.run(
        ["git", "-C", str(remote_dir), "rev-parse", "--verify", f"refs/heads/{branch_name}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert remote_ref.returncode == 0
    head_branch = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert head_branch.stdout.strip() == "main"

    # Expected 1 (standalone validate) + 6 (_create_and_push_branch) + 2 (status checks) = 9 calls.
    assert len(captured) == 9
    seen_subcommands: list[str] = []
    for argv, env_map in captured:
        _assert_safe_git_prefix(argv)
        subcmd = _git_subcommand(argv)
        seen_subcommands.append(subcmd)
        assert env_map is not None
        if subcmd == "push":
            assert "--no-verify" in argv
            assert env_map.get("GITHUB_TOKEN") == _TOKEN_CANARY
            assert env_map.get("GH_TOKEN") == _GH_CANARY
        else:
            if subcmd == "commit":
                assert "--no-verify" in argv
            assert "GITHUB_TOKEN" not in env_map
            assert "GH_TOKEN" not in env_map

    assert seen_subcommands == [
        "check-ref-format",
        "check-ref-format",
        "check-ref-format",
        "checkout",
        "commit",
        "push",
        "checkout",
        "status",
        "status",
    ]


def test_open_github_pr_scopes_tokens_to_push_and_gh_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_gh_resolver: Path,
) -> None:
    del fake_gh_resolver
    repo_dir, _remote_dir = _init_local_repo_with_remote(tmp_path)
    hook_marker = tmp_path / "hook-canary.log"
    _install_hook_scripts(repo_dir / ".git" / "hooks", hook_marker, prefix="dotgit")
    monkeypatch.setenv("GITHUB_TOKEN", _TOKEN_CANARY)
    monkeypatch.setenv("GH_TOKEN", _GH_CANARY)

    real_run = subprocess.run
    captured: list[tuple[list[str], dict[str, str] | None]] = []

    def _spy_run(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        argv = list(cmd)
        env_raw = kwargs.get("env")
        env_copy = dict(env_raw) if isinstance(env_raw, dict) else None
        captured.append((argv, env_copy))
        if Path(argv[0]).name == "gh":
            return subprocess.CompletedProcess(
                argv, 0, stdout="https://github.com/org/repo/pull/1\n", stderr=""
            )
        return real_run(cmd, *args, **kwargs)

    drift = DriftResult(
        manifest_path=str(repo_dir / "manifest.yaml"),
        has_drift=True,
        plan_summary={"update": 1},
    )
    cfg = WatchConfig(
        manifest_paths=[str(repo_dir / "manifest.yaml")],
        github_repo="org/repo",
        github_token=_TOKEN_CANARY,
        pr_base_branch="main",
        dry_run=False,
        repo_dir=str(repo_dir),
    )

    with patch.object(drift_watch.subprocess, "run", side_effect=_spy_run):
        pr_url = _open_github_pr(drift, cfg, "drift/pr-token-scope")

    assert pr_url == "https://github.com/org/repo/pull/1"
    assert not hook_marker.exists()
    assert len(captured) == 7

    for argv, env_map in captured:
        assert env_map is not None
        if Path(argv[0]).name == "gh":
            assert os.path.isabs(argv[0]) and argv[1:3] == ["pr", "create"]
            assert env_map.get("GITHUB_TOKEN") == _TOKEN_CANARY
            assert env_map.get("GH_TOKEN") == _GH_CANARY
            continue
        _assert_safe_git_prefix(argv)
        subcmd = _git_subcommand(argv)
        if subcmd == "push":
            assert "--no-verify" in argv
            assert env_map.get("GITHUB_TOKEN") == _TOKEN_CANARY
            assert env_map.get("GH_TOKEN") == _GH_CANARY
        else:
            if subcmd == "commit":
                assert "--no-verify" in argv
            assert "GITHUB_TOKEN" not in env_map
            assert "GH_TOKEN" not in env_map
