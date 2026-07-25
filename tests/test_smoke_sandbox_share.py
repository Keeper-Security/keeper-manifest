"""Smoke sandbox Commander CLI strings stay aligned with Commander 18.x."""

from __future__ import annotations

import inspect
import sys
from pathlib import Path

_SMOKE_DIR = Path(__file__).resolve().parents[1] / "scripts" / "smoke"
sys.path.insert(0, str(_SMOKE_DIR))

import sandbox  # noqa: E402


def test_share_folder_grant_includes_record_target_for_can_edit_flags() -> None:
    source = inspect.getsource(sandbox._ensure_shared_to_user)
    assert "-r @existing" in source
    assert "-d on" in source and "-s on" in source
