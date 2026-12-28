"""C141-2: report/discover output writes stay dir_fd-anchored against ancestor swaps."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.cli import cmd_report
from keeper_manifest.core import path_guard


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c141_2_report_write_blocks_ancestor_swap_before_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    reports = root / "reports"
    outside = tmp_path / "outside"
    reports.mkdir(parents=True)
    outside.mkdir()
    swapped_backup = root / "reports_real"
    real_rename = os.rename
    swapped = False

    def swap_then_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        nonlocal swapped
        if not swapped and dst == "audit.json":
            swapped = True
            real_rename(reports, swapped_backup)
            os.symlink(outside, reports)
        real_rename(src, dst, **kwargs)

    monkeypatch.setattr(path_guard.os, "rename", swap_then_rename)
    cmd_report._write_or_echo('{"marker":"KM_SYNTH_REPORT"}\n', str(reports / "audit.json"))
    assert swapped is True
    assert not (outside / "audit.json").exists()
    assert (swapped_backup / "audit.json").read_text(encoding="utf-8") == (
        '{"marker":"KM_SYNTH_REPORT"}\n'
    )


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd semantics")
def test_c141_2_report_write_blocks_ancestor_swap_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    reports = root / "reports"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    real_open = os.open
    swapped = False

    def swap_then_open(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        nonlocal swapped
        if not swapped and path == "reports":
            swapped = True
            os.symlink(outside, reports)
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(path_guard.os, "open", swap_then_open)
    with pytest.raises(click.ClickException):
        cmd_report._write_or_echo('{"marker":"KM_SYNTH_REPORT"}\n', str(reports / "audit.json"))
    assert swapped is True
    assert not (outside / "audit.json").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes and dir_fd")
def test_c141_2_nested_writes_enforce_0600_and_refuse_symlink_and_dotdot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old_umask = os.umask(0o000)
    try:
        rep_out = tmp_path / "a" / "b" / "audit.json"
        cmd_report._write_or_echo('{"ok":true}\n', str(rep_out))
        assert stat.S_IMODE(rep_out.lstat().st_mode) == 0o600
        assert stat.S_IMODE(rep_out.parent.lstat().st_mode) == 0o700
    finally:
        os.umask(old_umask)

    victim = tmp_path / "victim.json"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "link.json"
    os.symlink(victim, link)
    with pytest.raises(click.ClickException):
        cmd_report._write_or_echo("pwn", str(link))
    assert victim.read_text(encoding="utf-8") == "keep"

    with pytest.raises(ValueError, match=r"\.\."):
        path_guard.write_text_atomic_dirfd(str(tmp_path / "a" / ".." / "escape.json"), "x")

    monkeypatch.setattr(path_guard, "_SUPPORTS_DIR_FD", False)
    with pytest.raises(ValueError, match="dir_fd"):
        path_guard.write_text_atomic_dirfd(str(tmp_path / "nodirfd.json"), "x")
