"""Regression: apply-state snapshot reads must not crash where O_NOFOLLOW is absent.

Native Windows has no ``os.O_NOFOLLOW`` / ``os.O_NONBLOCK``; the reader used to
reference them unconditionally and raised AttributeError on every apply.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from keeper_manifest.core import apply_state


@pytest.mark.parametrize("missing", ["O_NOFOLLOW", "O_NONBLOCK"])
def test_read_snapshot_works_without_posix_only_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    state = tmp_path / "state.json"
    state.write_text('{"k": 1}', encoding="utf-8")
    monkeypatch.delattr(os, missing, raising=False)

    assert apply_state._read_state_snapshot(state, "KEEPER_TEST_STATE") == {"k": 1}


def test_write_snapshot_works_without_posix_only_os_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: the write path must not need fchmod / O_DIRECTORY (Windows)."""
    target = tmp_path / "state.json"
    monkeypatch.delattr(os, "fchmod", raising=False)
    monkeypatch.delattr(os, "O_DIRECTORY", raising=False)

    apply_state._write_state_snapshot(target, {"k": 1}, "KEEPER_TEST_STATE")

    assert apply_state._read_state_snapshot(target, "KEEPER_TEST_STATE") == {"k": 1}
