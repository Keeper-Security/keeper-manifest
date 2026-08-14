"""Gap E TDD: minimum 8s spacing between consecutive live OTAT requests.

Sibling-D offline closure - decoupled from Y₁.7 full persona unfurl (Y₁.5/Y₁.6 gated).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_mixins import ksm as ksm_mod
from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests._fakes.commander import FakeKeeperParams
from tests.test_commander_cli_ksm_lifecycle import (
    _install_fake_ksm_module,
    _LifecycleKsmCommand,
)


@pytest.fixture(autouse=True)
def reset_otat_throttle() -> Any:
    ksm_mod._last_otat_request_start_monotonic = None
    yield
    ksm_mod._last_otat_request_start_monotonic = None


class _KsmMixinStub:
    """Minimal mixin host for _apply_ksm_token_add (same shape as token_apply tests)."""

    def __init__(self, cmd_output: str = "") -> None:
        self._ksm_app_rows_cache: list[dict[str, str]] | None = None
        self._cmd_output = cmd_output
        self.run_cmd_calls: list[list[str]] = []

    def _get_keeper_params(self) -> Any:
        return MagicMock()

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn()

    def _with_mc_context(self, mc: str | int, fn: Any) -> Any:
        return fn(MagicMock())

    def _run_cmd(self, args: list[str]) -> str:
        self.run_cmd_calls.append(args)
        return self._cmd_output

    def _write_marker(self, uid: str, marker: Any) -> None:
        pass

    def _vault_record_ref_for_uid(self, uid: str) -> Any:
        return None


class _Provider(_KsmMixin, _KsmMixinStub):  # type: ignore[misc]
    """Bind mixin methods onto the stub base."""


def _token_change(name: str = "Test Token", app_uid_ref: str = "APP-UID-001") -> Change:
    uid_ref = f"keeper-ksm:tokens:{name.lower().replace(' ', '-')}"
    return Change(
        uid_ref=uid_ref,
        resource_type="ksm_token",
        kind=ChangeKind.CREATE,
        title=name,
        before={},
        after={
            "name": name,
            "app_uid_ref": f"keeper-ksm:apps:{app_uid_ref}",
            "one_time": True,
        },
    )


def test_single_otat_apply_does_not_call_sleep() -> None:
    url = "https://keepersecurity.com/otat/one"
    provider = _Provider(cmd_output=f"URL: {url}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    with patch("keeper_manifest.providers._commander_mixins.ksm.time.sleep") as mock_sleep:
        provider._apply_ksm_token_add(change, plan, dry_run=False)

    mock_sleep.assert_not_called()


def test_two_back_to_back_otat_calls_sleep_at_least_eight_seconds() -> None:
    url = "https://keepersecurity.com/otat/two"
    provider = _Provider(cmd_output=f"URL: {url}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    with (
        patch(
            "keeper_manifest.providers._commander_mixins.ksm.time.sleep",
        ) as mock_sleep,
        patch(
            "keeper_manifest.providers._commander_mixins.ksm.time.monotonic",
            side_effect=[1000.0, 1000.0, 1000.0, 1000.0],
        ),
    ):
        provider._apply_ksm_token_add(change, plan, dry_run=False)
        provider._apply_ksm_token_add(change, plan, dry_run=False)

    mock_sleep.assert_called_once()
    waited = mock_sleep.call_args[0][0]
    assert waited >= 8.0


def test_second_otat_after_long_gap_skips_sleep() -> None:
    url = "https://keepersecurity.com/otat/three"
    provider = _Provider(cmd_output=f"URL: {url}")
    change = _token_change()
    plan = Plan("ksm-test", [change], [])

    with (
        patch(
            "keeper_manifest.providers._commander_mixins.ksm.time.sleep",
        ) as mock_sleep,
        patch(
            "keeper_manifest.providers._commander_mixins.ksm.time.monotonic",
            side_effect=[1000.0, 1000.0, 1009.0, 1009.0],
        ),
    ):
        provider._apply_ksm_token_add(change, plan, dry_run=False)
        provider._apply_ksm_token_add(change, plan, dry_run=False)

    mock_sleep.assert_not_called()
    assert ksm_mod._last_otat_request_start_monotonic is not None


def test_apply_ksm_plan_two_token_creates_throttles_between_otat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = FakeKeeperParams()
    _LifecycleKsmCommand.reset()
    _install_fake_ksm_module(monkeypatch, _LifecycleKsmCommand)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(commander_cli, "_supports_secrets_manager_token_add", lambda: True)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._keeper_params = params
    provider._keeper_login_attempted = False
    provider._ksm_app_rows_cache = None
    provider._with_keeper_session_refresh = lambda operation: operation()
    provider._get_keeper_params = lambda: params

    argv_calls: list[list[str]] = []

    def fake_run_cmd(argv: list[str]) -> str:
        argv_calls.append(list(argv))
        return "URL: https://keepersecurity.com/otat/plan-path"

    provider._run_cmd = fake_run_cmd  # type: ignore[method-assign]

    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="tok.one",
            resource_type="ksm_token",
            title="t1",
            keeper_uid="",
            before={},
            after={"app_uid_ref": "keeper-ksm:apps:APP_UID"},
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="tok.two",
            resource_type="ksm_token",
            title="t2",
            keeper_uid="",
            before={},
            after={"app_uid_ref": "keeper-ksm:apps:APP_UID"},
        ),
    ]

    with (
        patch(
            "keeper_manifest.providers._commander_mixins.ksm.time.sleep",
        ) as mock_sleep,
        patch(
            "keeper_manifest.providers._commander_mixins.ksm.time.monotonic",
            side_effect=[2000.0] * 8,
        ),
    ):
        outcomes = provider.apply_ksm_plan(Plan("ksm", changes, []))

    assert len(outcomes) == 2
    assert mock_sleep.call_count == 1
    assert mock_sleep.call_args[0][0] >= 8.0
    assert argv_calls == [
        ["secrets-manager", "token", "add", "APP_UID"],
        ["secrets-manager", "token", "add", "APP_UID"],
    ]
