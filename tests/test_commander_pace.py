"""Tests for Commander API pacing (sharing plan/apply)."""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.providers import _commander_pace as pace_mod


@pytest.fixture(autouse=True)
def _reset_clocks() -> None:
    pace_mod.reset_pace_clocks_for_tests()
    yield
    pace_mod.reset_pace_clocks_for_tests()


def test_pace_before_api_honors_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_PACE_SEC", "0.05")
    with pace_mod.commander_pace_scope():
        pace_mod.pace_before_commander_api()
        t0 = time.monotonic()
        pace_mod.pace_before_commander_api()
        assert time.monotonic() - t0 >= 0.04


def test_pace_inactive_outside_scope() -> None:
    t0 = time.monotonic()
    pace_mod.pace_before_commander_api()
    assert time.monotonic() - t0 < 0.02


def test_sync_down_coalesced_skips_second_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC", "60")
    params = MagicMock()
    with patch("keepercommander.api.sync_down") as mock_sync:
        with pace_mod.commander_pace_scope(pace_sec=0):
            assert pace_mod.sync_down_coalesced(params) is True
            assert pace_mod.sync_down_coalesced(params) is False
        assert mock_sync.call_count == 1


def test_legacy_pace_env_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_SHARING_PACE_SEC", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_APPLY_PACE_SEC", "7")
    assert pace_mod.sharing_pace_sec() == 7.0
