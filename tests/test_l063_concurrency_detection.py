"""Tests for L063 concurrency-detection gap investigation.

Investigation context (Sibling-T, 2026-05-14):

W's pilot smoke (evidence 104-108) ran 5 parallel MSP-admin auth processes
against the live lab tenant. Three of five failed with:
  "KeeperApiError: two_factor_code_invalid: The Two-Factor code provided
   is invalid or expired."
None of the three .err files contained the L063 retry log line
("Retrying login after TOTP rotation race"), despite the retry envelope
being present in both KsmLoginHelper and EnvLoginHelper since commits
379cade / f94c373.

W's open question (parallel-mc-provisioning.md §6.1):
  "Either the cause-chain depth past two CapabilityError wraps escapes
   _is_totp_rotation_error, or configure_json_logging() suppresses the
   helper's INFO log line."

This test module:
1. Reproduces the exact error shape from evidence 106 and verifies that
   _is_totp_rotation_error detects it correctly (it does).
2. Verifies the retry envelope fires for that shape (it does).
3. Tests the double-wrap scenario (CapabilityError → CapabilityError →
   KeeperApiError) to confirm detection still works.
4. Tests the log-suppression hypothesis: INFO vs WARNING level.

Conclusion from investigation:
  The retry envelope DOES fire for the evidence-106 error shape.
  The most likely reason for "0 retries observed" in W's logs:
  (a) All 3 failing processes retry into the SAME next TOTP window
      simultaneously (because they all received the same error at the
      same time and slept the same duration), causing the retry to ALSO
      fail. The second failure propagates as a new CapabilityError which
      the CLI catches and prints.
  (b) The "Retrying..." log line is at INFO level but configure_json_logging()
      operates at WARNING level, silently dropping the log line.

Proposed patch (gated on parent review — see status doc):
  Change logger.info("Retrying ...") → logger.warning("Retrying ...")
  in _keeper_login_with_totp_retry.
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import MagicMock

import pytest
from keepercommander.error import KeeperApiError

from keeper_manifest.auth.helper import (
    _is_totp_rotation_error,
    _keeper_login_with_totp_retry,
)
from keeper_manifest.core.errors import CapabilityError


# ---------------------------------------------------------------------------
# Helper: build error shapes that match W's evidence
# ---------------------------------------------------------------------------


def _make_evidence_106_error() -> CapabilityError:
    """Reproduce the exact error shape from evidence 106-108.err.

    The file contains:
      "Commander login failed: KeeperApiError: two_factor_code_invalid:
       The Two-Factor code provided is invalid or expired."

    This shape: CapabilityError("Commander login failed: ...") from
    KeeperApiError("two_factor_code_invalid", "The Two-Factor code ...").
    """
    raw = KeeperApiError(
        "two_factor_code_invalid",
        "The Two-Factor code provided is invalid or expired.",
    )
    cap = CapabilityError(
        reason=f"Commander login failed: {type(raw).__name__}: {raw}",
        next_action=(
            "verify the Keeper admin login, password, and TOTP secret, then re-run. "
            "If the tenant requires device approval, switch to a custom helper that "
            "consents to the approval queue."
        ),
    )
    cap.__cause__ = raw
    return cap


def _make_double_wrapped_error() -> CapabilityError:
    """Reproduce the two-level CapabilityError wrap ('discovery failed:' prefix).

    The outer wrapper is emitted by the CLI/provider when discovery fails;
    the inner wrapper is from _perform_commander_login.
    """
    inner = _make_evidence_106_error()
    outer = CapabilityError(
        reason=f"discovery failed: {inner.reason}",
        next_action=inner.next_action,
    )
    outer.__cause__ = inner
    return outer


# ---------------------------------------------------------------------------
# Tests: _is_totp_rotation_error detection
# ---------------------------------------------------------------------------


class TestIsTotpRotationError:
    """Verify that _is_totp_rotation_error correctly detects the evidence-106 shape."""

    def test_detects_direct_keeper_api_error_result_code(self) -> None:
        """Plain KeeperApiError with result_code='two_factor_code_invalid' is detected."""
        exc = KeeperApiError("two_factor_code_invalid", "stale")
        assert _is_totp_rotation_error(exc) is True

    def test_detects_direct_keeper_api_error_message_form(self) -> None:
        """KeeperApiError with human-friendly message form is detected."""
        exc = KeeperApiError("auth_failed", "The Two-Factor code provided is invalid")
        assert _is_totp_rotation_error(exc) is True

    def test_detects_evidence_106_exact_shape(self) -> None:
        """CapabilityError wrapping KeeperApiError (evidence 106 shape) IS detected.

        This is the core finding: the retry envelope DOES work for this shape.
        If this test fails, the detection gap is at the CapabilityError->cause chain
        level, not the log-suppression level.
        """
        cap = _make_evidence_106_error()
        # This MUST return True — if False, detection is broken
        assert _is_totp_rotation_error(cap) is True, (
            "REGRESSION: _is_totp_rotation_error does NOT detect the evidence-106 shape. "
            "This means the CapabilityError __cause__ chain walk is broken."
        )

    def test_detects_double_wrapped_shape(self) -> None:
        """CapabilityError→CapabilityError→KeeperApiError (double-wrap) is detected.

        If 'discovery failed:' is added by the provider/CLI, the chain is
        two CapabilityError levels deep before reaching KeeperApiError.
        _is_totp_rotation_error must walk both.
        """
        outer = _make_double_wrapped_error()
        assert _is_totp_rotation_error(outer) is True, (
            "REGRESSION: double-CapabilityError-wrapped shape is NOT detected. "
            "The __cause__ chain walk stops too early."
        )

    def test_does_not_detect_unrelated_capability_error(self) -> None:
        """CapabilityError with no TOTP-related cause is NOT detected."""
        cap = CapabilityError(
            reason="provider not configured",
            next_action="export KEEPER_MANIFEST_PROVIDER",
        )
        assert _is_totp_rotation_error(cap) is False

    def test_does_not_detect_non_totp_keeper_api_error(self) -> None:
        """KeeperApiError with unrelated result_code is NOT detected."""
        exc = KeeperApiError("invalid_password", "Bad password")
        cap = CapabilityError(reason=f"Commander login failed: {exc}", next_action="")
        cap.__cause__ = exc
        assert _is_totp_rotation_error(cap) is False

    def test_does_not_detect_plain_value_error(self) -> None:
        """Unrelated ValueError is NOT detected."""
        assert _is_totp_rotation_error(ValueError("unrelated")) is False


# ---------------------------------------------------------------------------
# Tests: retry envelope fires for evidence-106 shape
# ---------------------------------------------------------------------------


class TestRetryEnvelopeForEvidenceShape:
    """Verify the retry envelope fires when _is_totp_rotation_error would return True."""

    def test_retry_fires_for_evidence_106_shape(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Retry fires when _do_login raises the evidence-106 CapabilityError shape.

        Core investigation finding: the envelope DOES trigger. The 'retry count 0'
        observation in W's evidence is explained by log suppression, not by the
        envelope being absent.
        """
        sentinel = object()
        calls: list[int] = []
        slept: list[float] = []

        def fake_do_login(*_: Any, **__: Any) -> object:
            calls.append(1)
            if len(calls) == 1:
                raise _make_evidence_106_error()
            return sentinel

        monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda s: slept.append(s))
        monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_010)

        result = _keeper_login_with_totp_retry(fake_do_login)
        assert result is sentinel
        assert len(calls) == 2, "Expected exactly 2 calls (initial + retry)"
        assert len(slept) == 1, "Expected exactly 1 sleep (between initial and retry)"

    def test_retry_fires_for_double_wrapped_shape(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Retry fires when the error has the 'discovery failed:' double-wrap shape."""
        sentinel = object()
        calls: list[int] = []

        def fake_do_login(*_: Any, **__: Any) -> object:
            calls.append(1)
            if len(calls) == 1:
                raise _make_double_wrapped_error()
            return sentinel

        monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
        monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_010)

        result = _keeper_login_with_totp_retry(fake_do_login)
        assert result is sentinel
        assert len(calls) == 2

    def test_parallel_retry_both_fail_second_exception_propagates(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If retry ALSO raises (parallel collision scenario), second error propagates.

        This models the parallel-context behaviour: all N processes sleep to the
        same next window and retry simultaneously, causing the retry to ALSO fail.
        The second CapabilityError propagates to the CLI error handler.
        """
        second_error = _make_evidence_106_error()
        call_count = {"n": 0}

        def fake_do_login(*_: Any, **__: Any) -> object:
            call_count["n"] += 1
            raise _make_evidence_106_error() if call_count["n"] == 1 else second_error

        monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
        monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_010)

        with pytest.raises(CapabilityError) as exc_info:
            _keeper_login_with_totp_retry(fake_do_login)

        # Must be the SECOND error, not the first
        assert exc_info.value is second_error
        assert call_count["n"] == 2


# ---------------------------------------------------------------------------
# Tests: log level — the suppression hypothesis
# ---------------------------------------------------------------------------


class TestLogLevelSuppressionHypothesis:
    """Verify the log-suppression fix: retry log is now at WARNING level.

    W's parallel pilot (evidence 104) showed "retry count 0" despite the retry
    envelope being present. Investigation concluded the retry WAS firing but the
    INFO log was silently dropped by configure_json_logging() at WARNING+.

    Parent committed the INFO→WARNING fix in commit 3751bd1 (2026-05-14),
    sweeping Sibling-T's proposed patch. These tests verify the POST-PATCH
    state — WARNING level — which is now the locked behaviour.

    This closes W's open question §6.1 in parallel-mc-provisioning.md.
    """

    def test_retry_logs_at_warning_level(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Post-patch: retry log is at WARNING level (commit 3751bd1, 2026-05-14).

        Regression guard: if someone reverts to INFO, this test fails loudly.
        Pre-patch (INFO): W's evidence showed "retry count 0" because the log
        was invisible at WARNING+. Post-patch (WARNING): retry is observable.
        """
        call_count = {"n": 0}

        def fake_do_login(*_: Any, **__: Any) -> object:
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise _make_evidence_106_error()
            return object()

        monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
        monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_010)

        caplog.set_level(logging.DEBUG, logger="keeper_manifest.auth.helper")
        _keeper_login_with_totp_retry(fake_do_login)

        retry_records = [
            r for r in caplog.records if "TOTP rotation" in r.getMessage()
        ]
        assert retry_records, "No 'TOTP rotation' log record found — retry envelope may not be wired"
        # Locked to WARNING post-patch 3751bd1. Do NOT change back to INFO.
        assert retry_records[0].levelno == logging.WARNING, (
            "Expected WARNING level (post-patch 3751bd1). "
            "Regression: someone changed it back to INFO, breaking parallel-log visibility."
        )

    def test_retry_log_visible_at_warning_level(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Post-patch: retry log IS visible when caplog is at WARNING level.

        This is the key fix. Pre-patch (INFO): the retry fired but the log was
        silently dropped by configure_json_logging() at WARNING+, producing
        "retry count 0" in W's evidence despite the retry mechanism being correct.

        Post-patch (WARNING, commit 3751bd1): the retry log surfaces in production
        log streams. Operators running parallel-mc-apply.sh at -j ≥ 3 will now
        see "Retrying login after TOTP rotation race" in the subprocess stderr.
        """
        call_count = {"n": 0}

        def fake_do_login(*_: Any, **__: Any) -> object:
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise _make_evidence_106_error()
            return object()

        monkeypatch.setattr("keeper_manifest.auth.helper.time.sleep", lambda _s: None)
        monkeypatch.setattr("keeper_manifest.auth.helper.time.time", lambda: 1_700_000_010)

        # Simulate configure_json_logging() context — WARNING level only
        caplog.set_level(logging.WARNING, logger="keeper_manifest.auth.helper")
        _keeper_login_with_totp_retry(fake_do_login)

        retry_records = [
            r for r in caplog.records if "TOTP rotation" in r.getMessage()
        ]
        # Post-patch: retry IS visible at WARNING (pre-patch would be 0)
        assert len(retry_records) == 1, (
            "Expected 1 TOTP retry record at WARNING level (post-patch 3751bd1). "
            "If 0: regression to INFO (invisible at WARNING). "
            "If >1: retry fired more than once (unexpected)."
        )
        assert retry_records[0].levelno == logging.WARNING
        assert call_count["n"] == 2, "Retry must fire (2 calls: initial fail + retry)"


# ---------------------------------------------------------------------------
# Tests: parametrized signal detection (forward-compat)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "result_code,message",
    [
        ("two_factor_code_invalid", "The Two-Factor code provided is invalid or expired."),
        ("two_factor_code_invalid", "stale code"),
        ("auth_failed", "The Two-Factor code provided is invalid"),
        ("auth_failed", "Two-Factor code: invalid"),
    ],
)
def test_totp_error_signal_parametrized(result_code: str, message: str) -> None:
    """All observed TOTP error signal shapes trigger detection."""
    raw = KeeperApiError(result_code, message)
    cap = CapabilityError(reason=f"Commander login failed: {raw}", next_action="")
    cap.__cause__ = raw
    assert _is_totp_rotation_error(cap) is True


@pytest.mark.parametrize(
    "result_code,message",
    [
        ("invalid_password", "Bad password"),
        ("auth_failed", "Device not approved"),
        ("session_expired", "Session has expired"),
    ],
)
def test_non_totp_error_signal_not_detected(result_code: str, message: str) -> None:
    """Non-TOTP error signals do NOT trigger detection."""
    raw = KeeperApiError(result_code, message)
    cap = CapabilityError(reason=f"Commander login failed: {raw}", next_action="")
    cap.__cause__ = raw
    assert _is_totp_rotation_error(cap) is False
