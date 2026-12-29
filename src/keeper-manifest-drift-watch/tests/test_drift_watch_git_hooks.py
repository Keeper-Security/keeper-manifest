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

    # Expected 1 (standalone validate) + 7 (_create_and_push_branch) + 2 (status checks) = 10 calls.
    assert len(captured) == 10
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
        "diff",
        "checkout",
        "commit",
        "push",
        "checkout",
        "status",
        "status",
    ]


def test_create_and_push_branch_refuses_staged_secret_even_without_clean_git_flag(
    tmp_path: Path,
) -> None:
    repo_dir, remote_dir = _init_local_repo_with_remote(tmp_path)
    secret_file = repo_dir / "wip_secret.env"
    secret_file.write_text("TOKEN=synthetic-staged-value\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "wip_secret.env"], check=True)

    cfg = drift_watch.WatchConfig(
        manifest_paths=[str(repo_dir / "manifest.yaml")],
        repo_dir=str(repo_dir),
        require_clean_git=False,
    )
    assert cfg.require_clean_git is False

    branch_name = "drift/must-refuse-staged"
    ok = _create_and_push_branch(
        branch_name,
        str(repo_dir / "manifest.yaml"),
        {},
        "main",
        repo_dir=str(repo_dir),
    )
    assert ok is False

    # Branch must not exist locally or on the remote, and HEAD must stay on main.
    local_ref = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--verify", f"refs/heads/{branch_name}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert local_ref.returncode != 0
    remote_ref = subprocess.run(
        ["git", "-C", str(remote_dir), "rev-parse", "--verify", f"refs/heads/{branch_name}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert remote_ref.returncode != 0
    head_branch = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert head_branch.stdout.strip() == "main"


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
    assert len(captured) == 8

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


def test_create_and_push_branch_refuses_staged_gitlink_with_ignore_submodules_all(
    tmp_path: Path,
) -> None:
    repo_dir, remote_dir = _init_local_repo_with_remote(tmp_path)
    sub_dir = tmp_path / "sub"
    subprocess.run(["git", "init", "-b", "main", str(sub_dir)], check=True)
    subprocess.run(["git", "-C", str(sub_dir), "config", "user.name", "Test User"], check=True)
    subprocess.run(
        ["git", "-C", str(sub_dir), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    (sub_dir / "README.md").write_text("sub\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(sub_dir), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(sub_dir), "commit", "-m", "sub init"], check=True)
    sub_sha = subprocess.run(
        ["git", "-C", str(sub_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "diff.ignoreSubmodules", "all"],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(repo_dir),
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            sub_sha,
            "nested-sub",
        ],
        check=True,
    )

    branch_name = "drift/must-refuse-gitlink"
    ok = _create_and_push_branch(
        branch_name,
        str(repo_dir / "manifest.yaml"),
        {},
        "main",
        repo_dir=str(repo_dir),
    )
    assert ok is False

    local_ref = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--verify", f"refs/heads/{branch_name}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert local_ref.returncode != 0
    remote_ref = subprocess.run(
        ["git", "-C", str(remote_dir), "rev-parse", "--verify", f"refs/heads/{branch_name}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert remote_ref.returncode != 0
    head_branch = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert head_branch.stdout.strip() == "main"


def test_exec_and_capture_bounds_fallback_stdout_and_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limit = drift_watch._MAX_PLAN_STDOUT_BYTES
    oversized_b = b"x" * (limit + 500)
    oversized_s = "y" * (limit + 500)

    def _fake_bytes(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(["git"], 0, stdout=oversized_b, stderr=oversized_b)

    monkeypatch.setattr(
        drift_watch.km_exec.UserCommandExec, "resolve_and_audit", lambda c, cwd=None: c
    )
    monkeypatch.setattr(drift_watch.km_exec.UserCommandExec, "run", _fake_bytes)
    res_b = drift_watch._exec_and_capture(["git", "status"], cwd=None, env={}, timeout=5)
    assert len(res_b.stdout) == limit + 1
    assert len(res_b.stderr) == limit + 1

    def _fake_str(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["git"], 0, stdout=oversized_s, stderr=oversized_s)

    monkeypatch.setattr(drift_watch.km_exec.UserCommandExec, "run", _fake_str)
    res_s = drift_watch._exec_and_capture(["git", "status"], cwd=None, env={}, timeout=5)
    assert len(res_s.stdout) == limit + 1
    assert len(res_s.stderr) == limit + 1


def test_git_working_tree_is_clean_detects_dirty_ignored_submodule(tmp_path: Path) -> None:
    repo_dir, _remote_dir = _init_local_repo_with_remote(tmp_path)
    sub_dir = tmp_path / "nested-origin"
    subprocess.run(["git", "init", "-b", "main", str(sub_dir)], check=True)
    subprocess.run(["git", "-C", str(sub_dir), "config", "user.name", "Test User"], check=True)
    subprocess.run(
        ["git", "-C", str(sub_dir), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    (sub_dir / "README.md").write_text("nested\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(sub_dir), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(sub_dir), "commit", "-m", "nested init"], check=True)

    subprocess.run(
        [
            "git",
            "-C",
            str(repo_dir),
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            str(sub_dir),
            "nested",
        ],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "config", "submodule.nested.ignore", "all"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", "add nested submodule"],
        check=True,
    )
    assert drift_watch._git_working_tree_is_clean(cwd=str(repo_dir)) is True

    (repo_dir / "nested" / "dirty.txt").write_text("untracked\n", encoding="utf-8")
    # Default git status hides the dirty submodule when submodule.nested.ignore=all.
    default_status = subprocess.run(
        ["git", "-C", str(repo_dir), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert default_status.stdout.strip() == ""
    assert drift_watch._git_working_tree_is_clean(cwd=str(repo_dir)) is False
