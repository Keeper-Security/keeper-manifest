"""Tests for L063 mitigation: ``KsmLoginHelper`` single-retry on TOTP rotation race.

Lesson L063 (``/Users/martin/.cursor-daybook-sync/LESSONS.md``):
KSM-backed TOTP credentials can collide with the 30 s rotation boundary in
tight-loop sequential applies. The mitigation is a single, bounded auto-retry
that lands in the next rotation window. This module exercises every documented
edge of that retry contract; the helper code lives in
``keeper_manifest/auth/helper.py``.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
from keepercommander.error import KeeperApiError

from keeper_manifest.auth import KsmLoginHelper


def _make_helper() -> KsmLoginHelper:
    return KsmLoginHelper(record_uid="ARGUID123456")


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


def test_totp_invalid_retry_sleep_27_when_five_seconds_into_window(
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
    # 1_700_000_000 % 30 == 20, so use 1_700_000_005 → (1_700_000_005 % 30) = 25
    # We want %30=5, so pick 1_699_999_985 (1_699_999_980 + 5).
    monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_699_999_985)

    helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert slept == [27]


def test_non_totp_keeper_api_error_does_not_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-TOTP KeeperApiError propagates immediately — no sleep, no retry."""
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
    """Forward-compat: 'The Two-Factor code provided is invalid' also triggers retry.

    The live evidence in JOURNAL 2026-05-14 12:29 UTC+1 captured this exact
    human-friendly form; the result_code form 'two_factor_code_invalid' was
    seen elsewhere. Both must trigger retry.
    """
    helper = _make_helper()
    sentinel_params = object()
    call_count = {"n": 0}

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        call_count["n"] += 1
        if call_count["n"] == 1:
            # result_code is something unrelated; the message carries the signal.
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


def test_retry_logs_warning_message_without_leaking_totp(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Retry emits a WARNING log line with the wait duration but never the TOTP secret.

    Upgraded from INFO to WARNING on 2026-05-14 (Sibling-T Track 2 finding):
    Python's root logger defaults to WARNING, so INFO was silently dropped when
    callers did not opt into ``KEEPER_MANIFEST_JSON_LOGS=1``. WARNING is the
    correct level for a recovery-from-abnormal event.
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


def test_retry_propagates_non_keeper_api_error_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-KeeperApiError exceptions (e.g. CapabilityError, ValueError) propagate as-is."""
    helper = _make_helper()
    slept: list[float] = []

    def fake_do_login(*_args: Any, **_kwargs: Any) -> object:
        raise ValueError("totally unrelated")

    monkeypatch.setattr(helper, "_do_login", fake_do_login)
    monkeypatch.setattr(
        "keeper_manifest.auth.helper.time.sleep",
        lambda s: slept.append(s),
    )

    with pytest.raises(ValueError, match="totally unrelated"):
        helper.keeper_login("operator@example.invalid", "password-value", "JBSWY3DPEHPK3PXP")

    assert slept == []
