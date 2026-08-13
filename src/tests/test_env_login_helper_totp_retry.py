"""Tests for L063 mitigation: ``EnvLoginHelper`` single-retry on TOTP rotation race.

Mirrors :mod:`tests.test_ksm_login_helper_totp_retry` for the env-backed
helper. Both helpers funnel through ``_perform_commander_login`` and can
therefore be hit by the same 30 s rotation collision; the auto-retry
contract must be identical so sequential env-based applies recover the
same way KSM-based ones do.

Subagent f1ad6ca7 (2026-05-14) flagged the asymmetry: KsmLoginHelper had
the retry envelope since 379cade, EnvLoginHelper did not. This module
exercises every documented edge of that retry contract for the env path.
The implementation lives in ``keeper_manifest/auth/helper.py``.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.error import KeeperApiError

from keeper_manifest.auth import EnvLoginHelper
from keeper_manifest.core.errors import CapabilityError


def _make_helper() -> EnvLoginHelper:
    return EnvLoginHelper()


def test_totp_invalid_triggers_single_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A first-call TOTP failure triggers one retry; second call returns params."""
    helper = _make_helper()
    sentinel_params = object()
    calls: list[dict[str, Any]] = []
    slept: list[float] = []

    def fake_do_login(email: str, password: str, totp_secret: str, **kwargs: Any) -> object:
        calls.append(
            {
                "email": email,
                "password": password,
                "totp_secret": totp_secret,
                "kwargs": kwargs,
            }
        )
        if len(calls) == 1:
            raise KeeperApiError(
                "two_factor_code_invalid", "The Two-Factor code provided is invalid"
            )
        return sentinel_params

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_000)

    result = helper.keeper_login(
        "operator@example.invalid",
        "password-value",
        "JBSWY3DPEHPK3PXP",
        config_path="/tmp/keeper.json",
    )

    assert result is sentinel_params
    assert len(calls) == 2
    assert len(slept) == 1
    assert 2 < slept[0] <= 32  # (30 - n%30) + 2, strict upper bound


def test_totp_invalid_retry_uses_next_rotation_window_sleep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """At 5s past a window edge, retry sleeps (30 - 5) + 2 = 27 seconds."""
    helper = _make_helper()
    slept: list[float] = []
    call_count = {"n": 0}

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise KeeperApiError("two_factor_code_invalid", "stale code")
        return object()

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )
    # 1_699_999_985 % 30 == 5  ⇒ sleep should be (30 - 5) + 2 = 27.
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_699_999_985)

    helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert slept == [27]


def test_non_totp_keeper_api_error_does_not_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-TOTP KeeperApiError propagates immediately - no sleep, no retry."""
    helper = _make_helper()
    slept: list[float] = []
    call_count = {"n": 0}

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        raise KeeperApiError("invalid_password", "Wrong password")

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )

    with pytest.raises(KeeperApiError) as exc_info:
        helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert exc_info.value.result_code == "invalid_password"
    assert call_count["n"] == 1
    assert slept == []


def test_totp_retry_failure_propagates_second_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If retry ALSO fails, the second exception propagates (not the first)."""
    helper = _make_helper()
    second_error = KeeperApiError("two_factor_code_invalid", "second call: still invalid")
    first_error = KeeperApiError("two_factor_code_invalid", "first call: race window")
    errors_to_raise = [first_error, second_error]

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        raise errors_to_raise.pop(0)

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_000)

    with pytest.raises(KeeperApiError) as exc_info:
        helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert exc_info.value is second_error
    assert "second call" in exc_info.value.message


def test_two_factor_code_invalid_substring_match_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The 'The Two-Factor code provided is invalid' message form also triggers retry."""
    helper = _make_helper()
    sentinel_params = object()
    call_count = {"n": 0}

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        if call_count["n"] == 1:
            # result_code unrelated; the message carries the signal.
            raise KeeperApiError("auth_failed", "The Two-Factor code provided is invalid")
        return sentinel_params

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_000)

    result = helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert result is sentinel_params
    assert call_count["n"] == 2


def test_successful_first_login_no_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Happy path: _do_login succeeds first call, sleep never invoked."""
    helper = _make_helper()
    sentinel_params = object()
    call_count = {"n": 0}
    slept: list[float] = []

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        return sentinel_params

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )

    result = helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert result is sentinel_params
    assert call_count["n"] == 1
    assert slept == []


def test_capability_error_with_totp_cause_triggers_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Production wraps the raw KeeperApiError as CapabilityError with ``raise … from exc``.

    The retry envelope must walk the ``__cause__`` chain so the wrapped
    form still triggers the rotation-race retry. Mirrors the detector
    contract documented at ``_is_totp_rotation_error``.
    """
    helper = _make_helper()
    sentinel_params = object()
    call_count = {"n": 0}
    slept: list[float] = []

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        if call_count["n"] == 1:
            inner = KeeperApiError("two_factor_code_invalid", "stale code")
            try:
                raise inner
            except KeeperApiError as exc:
                raise CapabilityError(
                    reason="Commander login failed: KeeperApiError: stale code",
                    next_action="retry",
                ) from exc
        return sentinel_params

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_000)

    result = helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert result is sentinel_params
    assert call_count["n"] == 2
    assert len(slept) == 1


def test_env_login_no_totp_does_not_retry_if_helper_has_no_totp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-TOTP errors propagate immediately even when the helper is otherwise unconfigured.

       Confirms the detector is correctly scoped: it only fires on TOTP
       rotation signals (``two_factor_code_invalid`` / ``Two-Factor code``).
       Other auth errors (e.g. missing-credential, invalid-password) bypass
       the retry path. Also covers the case where ``totp_secret`` is empty
    - empty TOTP must never trigger spurious retries.
    """
    helper = _make_helper()
    slept: list[float] = []
    call_count = {"n": 0}

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        raise CapabilityError(
            reason="EnvLoginHelper missing env vars: KEEPER_TOTP_SECRET",
            next_action="export KEEPER_TOTP_SECRET",
        )

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )

    with pytest.raises(CapabilityError, match="missing env vars"):
        helper.keeper_login("operator@example.invalid", "password-value", "")

    assert call_count["n"] == 1
    assert slept == []


def test_retry_logs_warning_message_without_leaking_totp(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Retry emits a WARNING log line with the wait duration but never the TOTP secret.

    Bonus mirror of the KSM ``test_retry_logs_warning_message_without_leaking_totp``
    coverage. The retry log line is a key ops signal - it must be loud
    enough to surface in logs but never carry the base32 seed. Upgraded
    INFO → WARNING on 2026-05-14 (Sibling-T Track 2 finding): Python root
    logger defaults to WARNING; INFO was silently dropped from subprocess
    contexts that did not opt into ``KEEPER_MANIFEST_JSON_LOGS=1``.
    """
    helper = _make_helper()
    call_count = {"n": 0}

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise KeeperApiError("two_factor_code_invalid", "stale")
        return object()

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_005)

    caplog.set_level(logging.WARNING, logger="keeper_manifest.auth.helper")

    helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    matching = [
        rec
        for rec in caplog.records
        if "TOTP rotation" in rec.getMessage() or "totp rotation" in rec.getMessage().lower()
    ]
    assert matching, "expected a WARNING log line about TOTP rotation retry"
    for rec in matching:
        assert rec.levelno == logging.WARNING
        assert "JBSWY3DPEHPK3PXP" not in rec.getMessage()


def test_bug37_login_cache_cleared_on_user_mismatch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Stale Commander device token for a different config user is purged before login."""
    import keeper_manifest.auth.helper as helper_module

    config_path = tmp_path / "commander.json"
    config_path.write_text(
        '{"user":"b@example.com","device_token":"cached-token","clone_code":"cached-clone"}',
        encoding="utf-8",
    )
    login_calls: list[tuple[str, str | None, dict[str, Any]]] = []

    class _FakeParams:
        def __init__(self, *, config_filename: str, config: dict[str, Any]) -> None:
            self.config_filename = config_filename
            self.config = dict(config)
            self.user = self.config.get("user")
            self.device_token = self.config.get("device_token")
            self.clone_code = self.config.get("clone_code")
            self.password = ""
            self.server = ""
            self.session_token = ""

    def fake_login(params: Any, *, login_ui: Any) -> None:  # noqa: ARG001
        login_calls.append((params.user, params.device_token, dict(params.config)))
        params.session_token = "SESSION"

    monkeypatch.setitem(
        sys.modules,
        "pyotp",
        SimpleNamespace(TOTP=lambda _secret: SimpleNamespace(now=lambda: "123456")),
    )
    monkeypatch.setattr(helper_module, "_sleep_past_totp_edge", lambda *_args, **_kw: None)
    monkeypatch.setattr("keepercommander.params.KeeperParams", _FakeParams)
    monkeypatch.setattr(
        "keepercommander.config_storage.loader.load_config_properties", lambda _: None
    )
    monkeypatch.setattr("keepercommander.api.login", fake_login)
    caplog.set_level(logging.INFO, logger="keeper_manifest.auth.helper")

    result = helper_module._perform_commander_login(
        "a@example.com",
        "password-value",
        "JBSWY3DPEHPK3PXP",
        config_path=str(config_path),
        server=None,
    )

    assert result.session_token == "SESSION"
    assert login_calls == [("a@example.com", None, {"user": "a@example.com"})]
    assert (
        "Clearing cached session: config user 'a@example.com' differs from cached 'b@example.com'"
        in caplog.text
    )
