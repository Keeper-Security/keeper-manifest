"""C143-1: atomic_write_text(root=...) stays dir_fd-anchored against ancestor swaps."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import cmd_generate_workflow, cmd_ksm_ref
from keeper_manifest.core import path_guard


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c143_1_atomic_write_text_root_blocks_swap_before_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    sub = root / "sub"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    backup = root / "sub_real"
    real_rename = os.rename
    swapped = False

    def swap_then_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal swapped
        if not swapped and dst == "output.yaml":
            swapped = True
            real_rename(sub, backup)
            os.symlink(outside, sub)
        real_rename(src, dst, **kwargs)

    monkeypatch.setattr(path_guard.os, "rename", swap_then_rename)
    old_umask = os.umask(0o000)
    try:
        path_guard.atomic_write_text(sub / "output.yaml", "KM_SYNTH_ATOMIC_ESCAPE", root=root)
    finally:
        os.umask(old_umask)
    assert swapped is True
    assert not (outside / "output.yaml").exists()
    pinned = backup / "output.yaml"
    assert pinned.read_text(encoding="utf-8") == "KM_SYNTH_ATOMIC_ESCAPE"
    assert stat.S_IMODE(pinned.lstat().st_mode) == 0o600


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c143_1_atomic_write_text_root_blocks_swap_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    sub = root / "sub"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    real_open = os.open
    swapped = False

    def swap_then_open(p: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        nonlocal swapped
        if not swapped and p == "sub":
            swapped = True
            os.symlink(outside, sub)
        return real_open(p, flags, mode, **kwargs)

    monkeypatch.setattr(path_guard.os, "open", swap_then_open)
    with pytest.raises(OSError):
        path_guard.atomic_write_text(sub / "output.yaml", "KM_SYNTH_ATOMIC_ESCAPE", root=root)
    assert swapped is True
    assert not (outside / "output.yaml").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c143_1_ksm_ref_inject_blocks_ancestor_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    sub = ws / "sub"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    manifest = ws / "private.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "name: demo\n"
        "records:\n"
        "  - uid_ref: demo.db\n"
        "    title: DB\n"
        "    type: login\n"
        "    notes: KM_SYNTH_PRIVATE_NOTE\n",
        encoding="utf-8",
    )
    os.chmod(manifest, 0o600)
    real_open = os.open
    swapped = False

    def swap_then_open(p: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        nonlocal swapped
        if not swapped and p == "sub":
            swapped = True
            os.symlink(outside, sub)
        return real_open(p, flags, mode, **kwargs)

    monkeypatch.chdir(ws)
    monkeypatch.setattr(path_guard.os, "open", swap_then_open)
    result = CliRunner().invoke(
        cmd_ksm_ref.ksm_ref_group,
        [
            "inject",
            str(manifest),
            "--uid-ref",
            "demo.db",
            "--ksm-uid",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--output",
            "sub/new.yaml",
        ],
    )
    assert result.exit_code != 0
    assert swapped is True
    assert not (outside / "new.yaml").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c143_1_generate_workflow_blocks_ancestor_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    (ws / ".git").mkdir(parents=True)
    manifests = ws / "manifests"
    manifests.mkdir()
    (manifests / "a.yaml").write_text(
        "schema: keeper-vault.v1\nname: demo\nrecords: []\n",
        encoding="utf-8",
    )
    sub = ws / "sub"
    outside = tmp_path / "outside"
    outside.mkdir()
    real_open = os.open
    swapped = False

    def swap_then_open(p: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        nonlocal swapped
        if not swapped and p == "sub":
            swapped = True
            os.symlink(outside, sub)
        return real_open(p, flags, mode, **kwargs)

    monkeypatch.chdir(ws)
    monkeypatch.setattr(path_guard.os, "open", swap_then_open)
    result = CliRunner().invoke(
        cmd_generate_workflow.generate_workflow,
        [
            "--platform",
            "github",
            "--manifest",
            "manifests/a.yaml",
            "--output",
            "sub/out.yml",
        ],
    )
    assert result.exit_code != 0
    assert swapped is True
    assert not (outside / "out.yml").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c143_1_fails_closed_when_dir_fd_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    with pytest.raises(ValueError, match="dir_fd"):
        path_guard.write_text_atomic_dirfd(root / "a.yaml", "x")
