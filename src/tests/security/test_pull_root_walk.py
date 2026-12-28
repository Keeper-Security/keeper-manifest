"""Regression tests for pull root and ensure_private_dir ancestor-swap confinement."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.cli.cmd_pull import _write_pulled_yaml_dirfd
from keeper_manifest.core.path_guard import ensure_private_dir

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or os.open not in os.supports_dir_fd,
    reason="dir_fd atomic confinement tests require POSIX dir_fd support",
)


def test_pull_rejects_ancestor_swap_before_root_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "parent"
    pull_root = parent / "ws"
    pull_root.mkdir(parents=True)
    outside = tmp_path / "outside"
    (outside / "ws").mkdir(parents=True)
    former = tmp_path / "former"

    real_open = os.open
    swapped = False

    def _swap_parent(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal swapped
        if not swapped and os.fspath(path) == "parent" and dir_fd is not None:
            swapped = True
            parent.rename(former)
            parent.symlink_to(outside)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _swap_parent)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {_swap_parent})

    with pytest.raises(ValueError, match="symlink"):
        _write_pulled_yaml_dirfd(pull_root, Path("secret.yaml"), "SYNTHETIC_SECRET_CANARY\n")

    assert swapped is True
    assert not (outside / "ws" / "secret.yaml").exists()
    assert not (former / "ws" / "secret.yaml").exists()


def test_pull_rejects_root_swap_before_root_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "parent"
    pull_root = parent / "ws"
    pull_root.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    former = parent / "former_ws"

    real_open = os.open
    swapped = False

    def _swap_root(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal swapped
        if not swapped and os.fspath(path) == "ws" and dir_fd is not None:
            swapped = True
            pull_root.rename(former)
            pull_root.symlink_to(outside)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _swap_root)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {_swap_root})

    with pytest.raises(ValueError, match="symlink"):
        _write_pulled_yaml_dirfd(pull_root, Path("secret.yaml"), "SYNTHETIC_SECRET_CANARY\n")

    assert swapped is True
    assert not (outside / "secret.yaml").exists()
    assert not (former / "secret.yaml").exists()


def test_ensure_private_dir_rejects_root_ancestor_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "parent"
    ws = parent / "ws"
    ws.mkdir(parents=True)
    outside = tmp_path / "outside"
    (outside / "ws").mkdir(parents=True)
    former = tmp_path / "former"

    real_open = os.open
    swapped = False

    def _swap_parent(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal swapped
        if not swapped and os.fspath(path) == "parent" and dir_fd is not None:
            swapped = True
            parent.rename(former)
            parent.symlink_to(outside)
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", _swap_parent)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {_swap_parent})

    with pytest.raises(ValueError, match="symlink"):
        ensure_private_dir(ws / "priv", root=ws)

    assert swapped is True
    assert not (outside / "ws" / "priv").exists()


def test_pull_and_ensure_private_dir_normal_write_under_clean_root(tmp_path: Path) -> None:
    pull_root = tmp_path / "parent" / "ws"
    pull_root.mkdir(parents=True)
    out = _write_pulled_yaml_dirfd(pull_root, Path("sub/ok.yaml"), "schema: keeper-vault.v1\n")
    assert out.is_file() and not out.is_symlink()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    priv = ensure_private_dir(pull_root / "priv", root=pull_root)
    assert priv.is_dir() and not priv.is_symlink()
    assert stat.S_IMODE(priv.stat().st_mode) == 0o700
