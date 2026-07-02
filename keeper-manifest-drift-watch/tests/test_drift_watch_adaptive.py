"""Tests for the adaptive polling interval in drift-watch daemon."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    watch_loop,
)


def test_watch_loop_adaptive_backoff_clean_run(caplog: pytest.LogCaptureFixture) -> None:
    """If no drift is detected, polling interval backs off by 1.5x up to the cap."""
    caplog.set_level(logging.INFO, logger="keeper_manifest_drift_watch.drift_watch")

    cfg = WatchConfig(
        manifest_paths=["manifest1.yaml", "manifest2.yaml"],
        poll_interval_seconds=60,
    )

    mock_plan = MagicMock(return_value=DriftResult(manifest_path="manifest1.yaml", has_drift=False))

    sleep_calls = []

    def mock_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)
        if len(sleep_calls) >= 4:
            raise KeyboardInterrupt

    with (
        patch("keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan", mock_plan),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", mock_sleep),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)

    assert len(sleep_calls) == 4
    assert sleep_calls[0] == 90.0
    assert sleep_calls[1] == 135.0
    assert sleep_calls[2] == 202.5
    assert sleep_calls[3] == 303.75

    log_msgs = [record.getMessage() for record in caplog.records]
    assert any("Backing off polling interval from 60.0s to 90.0s." in msg for msg in log_msgs)
    assert any("Backing off polling interval from 90.0s to 135.0s." in msg for msg in log_msgs)


def test_watch_loop_adaptive_backoff_max_cap(caplog: pytest.LogCaptureFixture) -> None:
    """Polling interval backoff is capped at 10x base_interval or 1 hour (3600s)."""
    caplog.set_level(logging.INFO, logger="keeper_manifest_drift_watch.drift_watch")

    cfg = WatchConfig(
        manifest_paths=["manifest1.yaml"],
        poll_interval_seconds=400,
    )

    mock_plan = MagicMock(return_value=DriftResult(manifest_path="manifest1.yaml", has_drift=False))

    sleep_calls = []

    def mock_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)
        if len(sleep_calls) >= 7:
            raise KeyboardInterrupt

    with (
        patch("keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan", mock_plan),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", mock_sleep),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)

    assert len(sleep_calls) == 7
    assert sleep_calls[5] == 3600.0
    assert sleep_calls[6] == 3600.0

    cfg_small = WatchConfig(
        manifest_paths=["manifest1.yaml"],
        poll_interval_seconds=5,
    )
    sleep_calls_small = []

    def mock_sleep_small(seconds: float) -> None:
        sleep_calls_small.append(seconds)
        if len(sleep_calls_small) >= 7:
            raise KeyboardInterrupt

    with (
        patch("keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan", mock_plan),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", mock_sleep_small),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg_small)

    assert sleep_calls_small[5] == 50.0
    assert sleep_calls_small[6] == 50.0


def test_watch_loop_adaptive_reset_on_drift(caplog: pytest.LogCaptureFixture) -> None:
    """If drift is detected, current polling interval is reset to configured poll_interval_seconds."""
    caplog.set_level(logging.INFO, logger="keeper_manifest_drift_watch.drift_watch")

    cfg = WatchConfig(
        manifest_paths=["manifest1.yaml"],
        poll_interval_seconds=10,
    )

    run_count = 0

    def plan_side_effect(path: str, *, repo_dir: str | None = None) -> DriftResult:
        nonlocal run_count
        run_count += 1
        if run_count == 3:
            return DriftResult(manifest_path=path, has_drift=True)
        return DriftResult(manifest_path=path, has_drift=False)

    sleep_calls = []

    def mock_sleep(seconds: float) -> None:
        sleep_calls.append(seconds)
        if len(sleep_calls) >= 4:
            raise KeyboardInterrupt

    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan",
            side_effect=plan_side_effect,
        ),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", mock_sleep),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)

    assert len(sleep_calls) == 4
    assert sleep_calls[0] == 15.0
    assert sleep_calls[1] == 22.5
    assert sleep_calls[2] == 10.0
    assert sleep_calls[3] == 15.0

    log_msgs = [record.getMessage() for record in caplog.records]
    assert any(
        "Drift detected. Resetting polling interval from 22.5s back to base 10s." in msg
        for msg in log_msgs
    )
