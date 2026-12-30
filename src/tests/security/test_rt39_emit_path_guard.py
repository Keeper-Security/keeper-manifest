"""Security regression tests for RT-39 (pre-commit emit-manifest outside-cwd path guard)."""

from __future__ import annotations

import os
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli._precommit.emit import emit_cmd


def test_rt39_outside_cwd_rejects_unicode_casefold_and_invisible_forbidden_dirs(
    tmp_path: Path, monkeypatch
) -> None:
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(cwd)

    # U+017F (long s) spells node_modules on case-folding filesystems (APFS).
    long_s = outside / "node_module\u017f" / ".env"
    res1 = CliRunner().invoke(emit_cmd, ["a.py:1", "--out", str(long_s)])
    assert res1.exit_code != 0
    assert not long_s.exists()

    # U+200B zero-width space inside .git segment.
    zwsp = outside / ".git\u200b" / "config"
    res2 = CliRunner().invoke(emit_cmd, ["a.py:1", "--out", str(zwsp)])
    assert res2.exit_code != 0
    assert not zwsp.exists()

    # Normal file outside cwd remains allowed (ordinary .env data file).
    env_file = outside / ".env"
    res3 = CliRunner().invoke(emit_cmd, ["a.py:1", "--out", str(env_file)])
    assert res3.exit_code == 0, res3.output
    assert env_file.is_file()
    if os.name != "nt":
        assert (env_file.stat().st_mode & 0o777) == 0o600
