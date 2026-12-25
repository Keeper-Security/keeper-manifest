"""Throttle helper coverage and refusal before unsupported OTAT request scheduling."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_mixins import ksm as ksm_mod
from keeper_manifest.providers.commander_cli import CommanderCliProvider


@pytest.fixture(autouse=True)
def reset_otat_throttle() -> Any:
    ksm_mod._last_otat_request_start_monotonic = None
    yield
    ksm_mod._last_otat_request_start_monotonic = None


@pytest.mark.parametrize(
    "starts, expected_wait", [([1000.0], None), ([1000.0, 1000.0], 8.0), ([1000.0, 1009.0], None)]
)
def test_throttle_helper_preserves_spacing(
    starts: list[float], expected_wait: float | None
) -> None:
    """Exercise the timing utility independently of the unsupported mutation route."""
    clock = [value for start in starts for value in (start, start)]
    with (
        patch("keeper_manifest.providers._commander_mixins.ksm.time.sleep") as sleep,
        patch("keeper_manifest.providers._commander_mixins.ksm.time.monotonic", side_effect=clock),
    ):
        for _ in starts:
            ksm_mod._throttle_otat_request_rate()
    if expected_wait is None:
        sleep.assert_not_called()
    else:
        sleep.assert_called_once_with(expected_wait)
    assert ksm_mod._last_otat_request_start_monotonic == starts[-1]


@pytest.mark.parametrize("dry_run", [False, True])
def test_apply_ksm_plan_tokens_never_schedule_unsupported_requests(
    monkeypatch: pytest.MonkeyPatch,
    dry_run: bool,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(commander_cli, "_supports_secrets_manager_token_add", lambda: True)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._ksm_app_rows_cache = None
    argv_calls: list[list[str]] = []
    params_calls: list[bool] = []

    def get_params() -> Any:
        params_calls.append(True)
        raise AssertionError("Unsupported token route must not open a session")

    def run_cmd(argv: list[str]) -> str:
        argv_calls.append(argv)
        return "URL: https://keepersecurity.com/otat/SHOULD_NOT_APPEAR"

    provider._get_keeper_params = get_params
    provider._run_cmd = run_cmd  # type: ignore[method-assign]
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref=f"tok.{name}",
            resource_type="ksm_token",
            title=name,
            before={},
            after={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA"},
        )
        for name in ("one", "two")
    ]
    plan = Plan("ksm", changes, [])
    with (
        patch("keeper_manifest.providers._commander_mixins.ksm.time.sleep") as sleep,
        patch("keeper_manifest.providers._commander_mixins.ksm.time.monotonic") as clock,
    ):
        if dry_run:
            results = provider.apply_ksm_plan(plan, dry_run=True)
            assert len(results) == 2
            assert all(result.details["dry_run"] is True for result in results)
            assert all(not result.keeper_uid for result in results)
        else:
            # Repeated attempts must refuse rather than scheduling even the first token.
            for _ in range(2):
                with pytest.raises(
                    CapabilityError, match="no verified UID-bound native mutation route"
                ) as exc:
                    provider.apply_ksm_plan(plan)
                assert "SHOULD_NOT_APPEAR" not in str(exc.value)
    sleep.assert_not_called()
    clock.assert_not_called()
    assert argv_calls == params_calls == []
    assert ksm_mod._last_otat_request_start_monotonic is None
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert "SHOULD_NOT_APPEAR" not in caplog.text
