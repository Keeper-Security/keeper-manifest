"""Security regression tests for C137-1 (pull dir_fd-anchored atomic writes)."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from keeper_manifest.cli.cmd_pull import _write_pulled_yaml_dirfd

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or os.open not in os.supports_dir_fd,
    reason="dir_fd atomic confinement tests require POSIX dir_fd support",
)


def test_c137_1_forced_ancestor_swap_cannot_write_outside_pull_root(tmp_path: Path) -> None:
    pull_root = (tmp_path / "work").resolve()
    pull_root.mkdir()
    sub = pull_root / "dir"
    sub.mkdir()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()

    marker = "schema: keeper-vault.v1\nname: KM_SYNTH_PULL_OUTSIDE_WRITE_9p2\n"
    real_rename = os.rename
    moved_dir = tmp_path / "moved_dir"
    swapped = False

    def _swap_then_rename(src, dst, *args, **kwargs):
        nonlocal swapped
        if not swapped:
            swapped = True
            sub.rename(moved_dir)
            sub.symlink_to(outside)
        return real_rename(src, dst, *args, **kwargs)

    with patch("keeper_manifest.cli.cmd_pull.os.rename", side_effect=_swap_then_rename):
        _write_pulled_yaml_dirfd(pull_root, Path("dir/out.yaml"), marker)

    assert swapped is True
    # Outside directory MUST remain untouched; the write stayed in the pinned dir_fd inode.
    assert not (outside / "out.yaml").exists()
    landed = moved_dir / "out.yaml"
    assert landed.is_file()
    assert stat.S_IMODE(landed.stat().st_mode) == 0o600
    assert landed.read_text(encoding="utf-8") == marker


def test_c137_1_swap_before_parent_open_refuses_symlink(tmp_path: Path) -> None:
    pull_root = (tmp_path / "work").resolve()
    pull_root.mkdir()
    sub = pull_root / "dir"
    sub.mkdir()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    moved = tmp_path / "moved"

    real_open = os.open
    swapped = False

    def _swap_on_subdir_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if not swapped and path == "dir" and "dir_fd" in kwargs:
            swapped = True
            sub.rename(moved)
            sub.symlink_to(outside)
        return real_open(path, flags, *args, **kwargs)

    with (
        patch("keeper_manifest.cli.cmd_pull.os.open", side_effect=_swap_on_subdir_open),
        pytest.raises(OSError),
    ):
        _write_pulled_yaml_dirfd(pull_root, Path("dir/out.yaml"), "schema: keeper-vault.v1\n")

    assert not (outside / "out.yaml").exists()


def test_c137_1_normal_nested_pull_and_0600_under_open_umask(tmp_path: Path) -> None:
    pull_root = (tmp_path / "work").resolve()
    pull_root.mkdir()
    old_umask = os.umask(0o000)
    try:
        out = _write_pulled_yaml_dirfd(
            pull_root, Path("nested/sub/out.yaml"), "schema: keeper-vault.v1\nname: ok\n"
        )
    finally:
        os.umask(old_umask)
    assert out == pull_root / "nested/sub/out.yaml"
    assert out.is_file() and not out.is_symlink()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert stat.S_IMODE((pull_root / "nested").stat().st_mode) == 0o700
    assert stat.S_IMODE((pull_root / "nested/sub").stat().st_mode) == 0o700


def test_c137_1_refuses_symlink_leaf_and_unavailable_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pull_root = (tmp_path / "work").resolve()
    pull_root.mkdir()
    victim = tmp_path / "victim.yaml"
    victim.write_text("KEEP", encoding="utf-8")
    (pull_root / "out.yaml").symlink_to(victim)

    with pytest.raises(ValueError, match="symlink"):
        _write_pulled_yaml_dirfd(pull_root, Path("out.yaml"), "NEW")
    assert victim.read_text(encoding="utf-8") == "KEEP"

    monkeypatch.setattr(os, "O_DIRECTORY", 0, raising=False)
    with pytest.raises(ValueError, match="dir_fd atomic confinement"):
        _write_pulled_yaml_dirfd(pull_root, Path("fresh.yaml"), "NEW")
