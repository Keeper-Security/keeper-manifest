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
