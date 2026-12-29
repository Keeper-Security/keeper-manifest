"""Shared repo-local git config inspection and safe ``-c`` override generation.

All config and pointer-file reads go through :mod:`keeper_manifest.core.boundaries.fs`
with pinned ``WorkspaceRoot`` context managers so symlinks, non-regular files
(FIFOs, devices, directories), and oversized files fail closed without leaking
directory descriptors.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.path_guard import (
    is_safe_git_subsection,
    is_symlink_or_junction,
    strip_git_config_value,
)

_GIT_SECTION_RE = re.compile(r'^\s*\[\s*([A-Za-z0-9-]+)(?:\s+"((?:\\.|[^"\\])*)")?\s*\]')
_GIT_PATH_LINE_RE = re.compile(r"^\s*path\s*=\s*(.+?)\s*$", re.IGNORECASE)
_GIT_FSMONITOR_LINE_RE = re.compile(r"^\s*fsmonitor\s*=\s*(.*)$", re.IGNORECASE)
_GIT_POINTER_MAX_BYTES = 4096
_GIT_MAX_CONFIG_BYTES = 1024 * 1024
_GIT_MAX_INCLUDE_DEPTH = 5
_GIT_MAX_CONFIG_FILES = 64


def _read_pointer_file(path: Path, *, label: str) -> str:
    with km_fs.WorkspaceRoot(path.parent, label=label) as ws:
        return km_fs.read_bytes(
            ws,
            path.name,
            max_bytes=_GIT_POINTER_MAX_BYTES,
            label=label,
        ).decode("utf-8", errors="ignore")


def repo_git_config_files(
    cwd: str | None = None,
    *,
    include_git_dir_env: bool = True,
) -> list[Path]:
    """Discover repo-local git config files without following symlinks or junctions."""
    config_files: list[Path] = []
    git_dirs: list[Path] = []
    if include_git_dir_env:
        git_dir_env = os.environ.get("GIT_DIR")
        if git_dir_env:
            git_dirs.append(Path(git_dir_env))
    start = Path(cwd) if cwd else Path.cwd()
    try:
        resolved_start = start.resolve()
    except OSError:
        resolved_start = start
    for directory in (resolved_start, *resolved_start.parents):
        dot_git = directory / ".git"
        if is_symlink_or_junction(dot_git):
            raise ValueError(f"refusing symlinked .git path: {dot_git}")
        if dot_git.is_dir():
            git_dirs.append(dot_git)
            break
        if dot_git.is_file():
            try:
                first_line = _read_pointer_file(dot_git, label="gitdir file")
            except (OSError, ValueError):
                break
            first_line = first_line.splitlines()[0].strip() if first_line else ""
            if first_line.lower().startswith("gitdir:"):
                raw_target = first_line[7:].strip()
                target = Path(raw_target)
                if not target.is_absolute():
                    target = directory / target
                if is_symlink_or_junction(target):
                    raise ValueError(f"refusing symlinked gitdir target: {target}")
                git_dirs.append(target.resolve())
            break
    seen_dirs: set[Path] = set()
    for git_dir in git_dirs:
        try:
            key = git_dir.resolve()
        except OSError:
            continue
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        config_files.append(key / "config")
        commondir = key / "commondir"
        if is_symlink_or_junction(commondir):
            raise ValueError(f"refusing symlinked commondir file: {commondir}")
        if commondir.is_file():
            try:
                common_raw = _read_pointer_file(commondir, label="commondir file").strip()
            except (OSError, ValueError):
                common_raw = ""
            if common_raw:
                common_path = Path(common_raw)
                if not common_path.is_absolute():
                    common_path = key / common_path
                if is_symlink_or_junction(common_path):
                    raise ValueError(f"refusing symlinked commondir target: {common_path}")
                config_files.append(common_path.resolve() / "config")
        worktree_cfg = key / "config.worktree"
        if is_symlink_or_junction(worktree_cfg) or worktree_cfg.exists():
            config_files.append(worktree_cfg)
    return config_files


def repo_git_config_overrides(
    cwd: str | None = None,
    *,
    include_diffs: bool = False,
    include_remotes: bool = False,
    include_git_dir_env: bool = True,
) -> list[str]:
    """Return ``-c`` overrides neutralizing repo-local fsmonitor, filter, diff, and remote hooks."""
    saw_fsmonitor = False
    filter_names: set[str] = set()
    diff_names: set[str] = set()
    remote_names: set[str] = set()
    visited: set[Path] = set()
    active_stack: set[Path] = set()

    def _scan_file(path: Path, depth: int) -> None:
        nonlocal saw_fsmonitor
        if depth > _GIT_MAX_INCLUDE_DEPTH:
            raise ValueError(f"git config include depth exceeded {_GIT_MAX_INCLUDE_DEPTH}: {path}")
        if is_symlink_or_junction(path):
            raise ValueError(f"refusing symlinked git config file: {path}")
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ValueError(f"unreadable git config file: {path}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular git config file: {path}")
        try:
            resolved = path.resolve()
        except OSError as exc:
            raise ValueError(f"unresolvable git config file: {path}") from exc
        if resolved in active_stack:
            raise ValueError(f"cyclic git config include refused: {path}")
        if resolved in visited:
            return
        if len(visited) >= _GIT_MAX_CONFIG_FILES:
            raise ValueError(f"git config include count exceeded {_GIT_MAX_CONFIG_FILES}")
        visited.add(resolved)
        active_stack.add(resolved)
        try:
            try:
                with km_fs.WorkspaceRoot(resolved.parent, label="git config file") as ws:
                    raw = km_fs.read_bytes(
                        ws,
                        resolved.name,
                        max_bytes=_GIT_MAX_CONFIG_BYTES,
                        label="git config file",
                    )
            except km_fs.ResourceLimitError as exc:
                raise ValueError(
                    f"git config file exceeds {_GIT_MAX_CONFIG_BYTES} bytes: {path}"
                ) from exc
            except (OSError, ValueError) as exc:
                raise ValueError(f"unreadable git config file: {path}") from exc
            section = ""
            for line in raw.decode("utf-8", errors="replace").splitlines():
                sec_match = _GIT_SECTION_RE.match(line)
                if sec_match:
                    section = sec_match.group(1).lower()
                    raw_sub = sec_match.group(2)
                    if raw_sub is not None:
                        sub = re.sub(r"\\(.)", r"\1", raw_sub)
                        if is_safe_git_subsection(sub):
                            if section == "filter":
                                filter_names.add(sub)
                            elif include_diffs and section == "diff":
                                diff_names.add(sub)
                            elif include_remotes and section == "remote":
                                remote_names.add(sub)
                    line = line[sec_match.end() :].strip()
                    if not line:
                        continue
                if section == "core" and _GIT_FSMONITOR_LINE_RE.match(line):
                    saw_fsmonitor = True
                elif section in ("include", "includeif"):
                    path_match = _GIT_PATH_LINE_RE.match(line)
                    if path_match:
                        inc_raw = strip_git_config_value(path_match.group(1))
                        if inc_raw.startswith("~"):
                            raise ValueError(
                                f"refusing tilde include path in git config: {inc_raw!r}"
                            )
                        if inc_raw:
                            inc_path = Path(inc_raw)
                            if not inc_path.is_absolute():
                                inc_path = resolved.parent / inc_path
                            _scan_file(inc_path, depth + 1)
        finally:
            active_stack.discard(resolved)

    for cfg in repo_git_config_files(cwd, include_git_dir_env=include_git_dir_env):
        _scan_file(cfg, 0)

    overrides: list[str] = []
    if saw_fsmonitor:
        overrides.extend(["-c", "core.fsmonitor=false"])
    for name in sorted(filter_names):
        overrides.extend(
            [
                "-c",
                f"filter.{name}.clean=",
                "-c",
                f"filter.{name}.smudge=",
                "-c",
                f"filter.{name}.process=",
                "-c",
                f"filter.{name}.required=false",
            ]
        )
    for name in sorted(diff_names):
        overrides.extend(
            [
                "-c",
                f"diff.{name}.command=",
                "-c",
                f"diff.{name}.textconv=",
            ]
        )
    for name in sorted(remote_names):
        overrides.extend(
            [
                "-c",
                f"remote.{name}.uploadpack=git-upload-pack",
                "-c",
                f"remote.{name}.receivepack=git-receive-pack",
            ]
        )
    return overrides
