"""Tests for ``keeper_manifest.providers._commander_mixins.auth_as_user``.

The helper authenticates AS a freshly-bootstrapped MC admin (using the
one-time password from their stash record), handles the forced
master-password change with a provider-generated permanent password, runs an
in-process ``api.sync_down`` to confirm the session is live, and returns the
authenticated ``KeeperParams`` together with the new permanent password.

This is the offline test layer - the real ``LoginV3Flow.login`` /
``api.sync_down`` calls are abstracted behind hookable seams
(``_run_login_flow`` / ``_run_sync_down`` / ``_generate_permanent_password``)
so we can drive every error path without touching the network.

Contract pinned by these tests:

1. Happy path with forced password change → login succeeds, helper provides
   ``new_password_if_reset_required`` to LoginV3Flow, sync_down runs,
   tuple ``(params, new_password)`` returned.
2. Device-not-approved → first login fails with that signature; helper
   re-runs ``approve_user_devices`` and retries; second attempt succeeds.
3. Device-not-approved twice → CapabilityError (clear next_action).
4. Invalid password (one-time-password already consumed) → CapabilityError
   with operator next_action: "operator must reset user via
   `enterprise-user --enable --force-set-password`".
5. Existing 2FA challenge during login → CapabilityError "user has 2FA
   enrolled already; this remediation path is not idempotent".
6. Password-complexity mismatch on forced change → provider regenerates with
   stronger complexity; succeeds on retry.
7. Session sync failure post-login → CapabilityError ("session established
   but sync_down failed; rerun apply or troubleshoot transport").
8. Idempotent re-call after permanent password is set → CapabilityError
   pointing operator at the stash record's now-stale OTP, rather than
   silently failing.
"""

from __future__ import annotations

import sys
import types
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.errors import CapabilityError

# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class _FakeMspParams:
    """Minimal MSP admin params surface - supplies device token for the
    fresh ``KeeperParams`` the helper builds for the bootstrapped user."""

    def __init__(self) -> None:
        self.user = "msp-admin@acme.com"
        self.device_token = "msp-device-token-abc"
        self.device_private_key = "MSP-PRIVATE-KEY-BYTES"
        self.config: dict[str, str] = {
            "device_token": self.device_token,
            "private_key": self.device_private_key,
        }


class _FakeUserParams:
    """Minimal target-user params - what the helper builds and returns."""

    def __init__(self, *, user: str, password: str) -> None:
        self.user = user
        self.password = password
        self.session_token = ""
        self.data_key: bytes | None = None
        self.config: dict[str, Any] = {}
        self.enterprise: dict[str, Any] = {}
        self.enforcements: dict[str, Any] = {}


# Sentinels for login outcomes - tests pass these to ``_run_login_flow`` to
# simulate the various branches LoginV3Flow / Commander surface.
class _DeviceNotApproved(Exception):
    """Raised by a fake ``_run_login_flow`` to simulate a device-not-approved
    response from the server."""


class _Existing2FAChallenge(Exception):
    """Raised by a fake ``_run_login_flow`` when the bootstrapped user
    already has 2FA enrolled (which means our remediation path is wrong;
    they should self-manage from here)."""


class _InvalidPassword(Exception):
    """Raised by a fake ``_run_login_flow`` when the one-time password is
    rejected (already consumed, expired, or wrong)."""


class _PasswordComplexityRejected(Exception):
    """Raised by a fake ``_run_login_flow`` when the new permanent password
    fails the enterprise's password complexity policy."""


# ---------------------------------------------------------------------------
# Test 1 - Happy path with forced password change
# ---------------------------------------------------------------------------


def test_happy_path_with_forced_password_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OTP login succeeds; server demands password change; helper supplies a
    fresh permanent password; sync_down runs; tuple returned."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    captured: dict[str, Any] = {}

    def _fake_run_login_flow(params: Any, *, new_password_if_reset_required: str) -> None:
        captured["login_user"] = params.user
        captured["login_initial_password"] = params.password
        captured["new_pwd_if_reset"] = new_password_if_reset_required
        # Simulate successful login + forced password change applied:
        params.session_token = "sess-tok-xxx"
        params.data_key = b"data-key-xxx"
        params.password = None  # cleared post-login per loginv3 behaviour

    def _fake_sync_down(params: Any) -> None:
        captured["sync_down_session"] = params.session_token

    def _fake_pre_approve(mc_params: Any, target_email: str, *, device_id: Any = None) -> Any:
        captured["pre_approve_email"] = target_email
        return MagicMock(deviceResponses=[])

    def _fake_generate_pwd(params: Any) -> str:
        return "NEW-PERMANENT-PWD-32-CHARS-XXXXX"

    monkeypatch.setattr(mod, "_run_login_flow", _fake_run_login_flow)
    monkeypatch.setattr(mod, "_run_sync_down", _fake_sync_down)
    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _fake_pre_approve)
    monkeypatch.setattr(mod, "_generate_permanent_password", _fake_generate_pwd)
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )

    msp_params = _FakeMspParams()
    user_params, new_pwd = mod.authenticate_as_bootstrapped_user(
        msp_params,
        email="demo@acme.com",
        one_time_password="OTP-FROM-STASH",
        target_mc="review-lab",
    )

    assert user_params.user == "demo@acme.com"
    assert user_params.session_token == "sess-tok-xxx"
    assert new_pwd == "NEW-PERMANENT-PWD-32-CHARS-XXXXX"
    assert captured["login_initial_password"] == "OTP-FROM-STASH"
    assert captured["new_pwd_if_reset"] == "NEW-PERMANENT-PWD-32-CHARS-XXXXX"
    assert captured["sync_down_session"] == "sess-tok-xxx"
    assert captured["pre_approve_email"] == "demo@acme.com"


# ---------------------------------------------------------------------------
# Test 2 - Device-not-approved retry succeeds
# ---------------------------------------------------------------------------


def test_device_not_approved_then_succeeds_after_pre_approve_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """First login fails with device-not-approved; helper re-runs the
    pre-approval and retries; second attempt succeeds."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    pre_approve_calls: list[str] = []
    login_attempts = {"count": 0}

    def _fake_pre_approve(mc_params: Any, target_email: str, *, device_id: Any = None) -> Any:
        pre_approve_calls.append(target_email)
        return MagicMock(deviceResponses=[])

    def _fake_run_login_flow(params: Any, *, new_password_if_reset_required: str) -> None:
        login_attempts["count"] += 1
        if login_attempts["count"] == 1:
            raise _DeviceNotApproved("device_needs_approval")
        params.session_token = "sess-tok-yyy"
        params.data_key = b"data-key-yyy"

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _fake_pre_approve)
    monkeypatch.setattr(mod, "_run_login_flow", _fake_run_login_flow)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWDPWDPWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    # Tell the helper how to recognise the device-not-approved exception class.
    monkeypatch.setattr(
        mod, "_LOGIN_DEVICE_NOT_APPROVED_EXCEPTIONS", (_DeviceNotApproved,), raising=False
    )

    msp_params = _FakeMspParams()
    user_params, new_pwd = mod.authenticate_as_bootstrapped_user(
        msp_params,
        email="demo@acme.com",
        one_time_password="OTP",
        target_mc="review-lab",
    )

    assert login_attempts["count"] == 2
    assert pre_approve_calls == ["demo@acme.com", "demo@acme.com"]
    assert user_params.session_token == "sess-tok-yyy"


# ---------------------------------------------------------------------------
# Test 3 - Device-not-approved persistent → CapabilityError
# ---------------------------------------------------------------------------


def test_device_not_approved_after_two_attempts_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both login attempts fail with device-not-approved → helper gives up
    cleanly with a CapabilityError pointing the operator at the manual path."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    monkeypatch.setattr(
        mod, "_pre_approve_devices_for_user", lambda mc, e, **kw: MagicMock(deviceResponses=[])
    )

    def _always_fail(params: Any, *, new_password_if_reset_required: str) -> None:
        raise _DeviceNotApproved("device_needs_approval")

    monkeypatch.setattr(mod, "_run_login_flow", _always_fail)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(
        mod, "_LOGIN_DEVICE_NOT_APPROVED_EXCEPTIONS", (_DeviceNotApproved,), raising=False
    )

    msp_params = _FakeMspParams()
    with pytest.raises(CapabilityError) as excinfo:
        mod.authenticate_as_bootstrapped_user(
            msp_params,
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )
    err = excinfo.value
    assert "device" in (err.reason or "").lower()
    assert err.next_action and "device-approve" in err.next_action


# ---------------------------------------------------------------------------
# Test 4 - Invalid password
# ---------------------------------------------------------------------------


def test_invalid_password_raises_capability_with_operator_next_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One-time password rejected (already consumed / wrong) → CapabilityError
    with operator next_action pointing at force-set-password."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    def _bad_pwd(params: Any, *, new_password_if_reset_required: str) -> None:
        raise _InvalidPassword("invalid auth hash")

    monkeypatch.setattr(
        mod, "_pre_approve_devices_for_user", lambda *a, **kw: MagicMock(deviceResponses=[])
    )
    monkeypatch.setattr(mod, "_run_login_flow", _bad_pwd)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(
        mod, "_LOGIN_INVALID_PASSWORD_EXCEPTIONS", (_InvalidPassword,), raising=False
    )

    with pytest.raises(CapabilityError) as excinfo:
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="STALE-OTP",
            target_mc="review-lab",
        )
    err = excinfo.value
    assert "password" in (err.reason or "").lower()
    assert err.next_action and "force-set-password" in err.next_action


# ---------------------------------------------------------------------------
# Test 5 - Existing 2FA challenge
# ---------------------------------------------------------------------------


def test_existing_2fa_challenge_raises_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """User already has 2FA enrolled → the auth-as-user remediation path is
    not idempotent; helper raises a clean CapabilityError."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    def _twofa(params: Any, *, new_password_if_reset_required: str) -> None:
        raise _Existing2FAChallenge("REQUIRES_2FA")

    monkeypatch.setattr(
        mod, "_pre_approve_devices_for_user", lambda *a, **kw: MagicMock(deviceResponses=[])
    )
    monkeypatch.setattr(mod, "_run_login_flow", _twofa)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(mod, "_LOGIN_TWOFA_EXCEPTIONS", (_Existing2FAChallenge,), raising=False)

    with pytest.raises(CapabilityError) as excinfo:
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )
    err = excinfo.value
    assert "2fa" in (err.reason or "").lower() or "two-factor" in (err.reason or "").lower()


# ---------------------------------------------------------------------------
# Test 6 - Password complexity mismatch → regenerate
# ---------------------------------------------------------------------------


def test_password_complexity_regenerates_until_compliant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """First generated password rejected by the enterprise complexity policy;
    provider regenerates with stronger complexity and succeeds on retry."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    pwd_calls: list[int] = []
    login_attempts = {"count": 0}

    def _gen_pwd(params: Any, attempt: int = 0) -> str:
        pwd_calls.append(len(pwd_calls) + 1)
        # First password is "weak", second is "strong"
        return "WEAK" if pwd_calls[-1] == 1 else "VeryStrongPassword!2026Long32Chars"

    def _fake_login(params: Any, *, new_password_if_reset_required: str) -> None:
        login_attempts["count"] += 1
        if "WEAK" in new_password_if_reset_required:
            raise _PasswordComplexityRejected("password complexity not met")
        params.session_token = "sess-OK"

    monkeypatch.setattr(
        mod, "_pre_approve_devices_for_user", lambda *a, **kw: MagicMock(deviceResponses=[])
    )
    monkeypatch.setattr(mod, "_run_login_flow", _fake_login)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", _gen_pwd)
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(
        mod, "_LOGIN_COMPLEXITY_REJECTED_EXCEPTIONS", (_PasswordComplexityRejected,), raising=False
    )

    user_params, new_pwd = mod.authenticate_as_bootstrapped_user(
        _FakeMspParams(),
        email="demo@acme.com",
        one_time_password="OTP",
        target_mc="review-lab",
    )

    assert login_attempts["count"] == 2
    assert len(pwd_calls) == 2
    assert new_pwd == "VeryStrongPassword!2026Long32Chars"


# ---------------------------------------------------------------------------
# Test 7 - Sync_down failure post-login
# ---------------------------------------------------------------------------


def test_session_sync_failure_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Login succeeds but post-login sync_down raises → CapabilityError; the
    helper does NOT swallow the failure because the caller relies on a
    fully-synced session for the subsequent TOTP enrolment / role attach."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    def _ok_login(params: Any, *, new_password_if_reset_required: str) -> None:
        params.session_token = "sess-OK"

    def _bad_sync(params: Any) -> None:
        raise RuntimeError("transport reset")

    monkeypatch.setattr(
        mod, "_pre_approve_devices_for_user", lambda *a, **kw: MagicMock(deviceResponses=[])
    )
    monkeypatch.setattr(mod, "_run_login_flow", _ok_login)
    monkeypatch.setattr(mod, "_run_sync_down", _bad_sync)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )

    with pytest.raises(CapabilityError) as excinfo:
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )
    assert "sync" in (excinfo.value.reason or "").lower()
    assert excinfo.value.next_action


# ---------------------------------------------------------------------------
# Test 8 - Idempotent re-call after permanent password is set
# ---------------------------------------------------------------------------


def test_idempotent_recall_after_permanent_password_set_raises_clear_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Re-calling the helper with a now-stale OTP (the user already has a
    permanent password from a prior successful run) → clean CapabilityError
    rather than silent retry loop or partial state corruption.

    Implementation: the underlying server returns the same "invalid auth
    hash" code that path #4 covers; we pin the same operator-actionable
    failure shape rather than letting the second attempt accidentally
    succeed against some other login path.
    """
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    def _stale_otp(params: Any, *, new_password_if_reset_required: str) -> None:
        raise _InvalidPassword("invalid auth hash on second-call")

    monkeypatch.setattr(
        mod, "_pre_approve_devices_for_user", lambda *a, **kw: MagicMock(deviceResponses=[])
    )
    monkeypatch.setattr(mod, "_run_login_flow", _stale_otp)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(
        mod, "_LOGIN_INVALID_PASSWORD_EXCEPTIONS", (_InvalidPassword,), raising=False
    )

    with pytest.raises(CapabilityError) as excinfo:
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="ALREADY-CONSUMED-OTP",
            target_mc="review-lab",
        )
    err = excinfo.value
    assert "force-set-password" in (err.next_action or "")
    # The helper must not have retried on this error class.


# ---------------------------------------------------------------------------
# Test 9 - Pre-approve always runs before login (defence-in-depth)
# ---------------------------------------------------------------------------


def test_pre_approve_runs_before_first_login_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The helper always pre-approves devices before the first login attempt,
    even on a fresh apply where there might not yet be pending devices to
    approve. This guarantees a clean idempotent shape: the caller never has
    to think about whether to pre-approve."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    pre_approve_called_before_login = {"value": False}

    def _pre(mc_params: Any, target_email: str, *, device_id: Any = None) -> Any:
        pre_approve_called_before_login["value"] = True
        return MagicMock(deviceResponses=[])

    def _login(params: Any, *, new_password_if_reset_required: str) -> None:
        assert pre_approve_called_before_login["value"] is True
        params.session_token = "OK"

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _pre)
    monkeypatch.setattr(mod, "_run_login_flow", _login)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )

    mod.authenticate_as_bootstrapped_user(
        _FakeMspParams(),
        email="demo@acme.com",
        one_time_password="OTP",
        target_mc="review-lab",
    )
    assert pre_approve_called_before_login["value"] is True


# ---------------------------------------------------------------------------
# Test 10 - target_mc_params threads MC-scoped params to device-approval
# ---------------------------------------------------------------------------


class _FakeMcParams:
    """Minimal MC-scoped params surface - the device-approval helper looks
    up users in ``mc_params.enterprise['users']``; in the live lab verification run
    the MC user is not visible from the MSP-parent's enterprise view, so
    auth-as-user needs to call device-approval with MC-scoped params."""

    def __init__(self, *, email: str, user_id: int = 4242) -> None:
        self.user = "msp-admin@acme.com"
        self.device_token = "msp-device-token-abc"
        self.device_private_key = "MSP-PRIVATE-KEY-BYTES"
        self.config: dict[str, str] = {
            "device_token": self.device_token,
            "private_key": self.device_private_key,
        }
        self.enterprise: dict[str, Any] = {
            "users": [
                {"enterprise_user_id": user_id, "username": email, "status": "active"},
            ],
            "devices_request_for_admin_approval": [],
        }


def test_target_mc_params_routes_device_approval_to_mc_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression test for the lab-verification gap:

    When ``target_mc_params`` is passed to ``authenticate_as_bootstrapped_user``,
    the device-approval helper MUST be called with those params (the MC-scoped
    KeeperParams whose enterprise tree contains the bootstrapped user), NOT
    the MSP-parent params (whose enterprise tree does not list MC-scoped
    users). Without this routing, ``approve_user_devices`` raises
    ``CapabilityError("target user … not found in mc_params.enterprise['users']")``
    every time the bootstrap flow runs against a real Commander session.

    The fix preserves backwards compatibility: callers that don't pass
    ``target_mc_params`` (e.g. all existing tests) still see device-approval
    invoked with ``msp_params``.
    """
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    captured: dict[str, Any] = {}

    def _fake_pre_approve(params: Any, target_email: str, *, device_id: Any = None) -> Any:
        captured["pre_approve_params_id"] = id(params)
        captured["pre_approve_email"] = target_email
        return MagicMock(deviceResponses=[])

    def _fake_run_login_flow(params: Any, *, new_password_if_reset_required: str) -> None:
        params.session_token = "ok"

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _fake_pre_approve)
    monkeypatch.setattr(mod, "_run_login_flow", _fake_run_login_flow)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )

    msp_params = _FakeMspParams()
    mc_params = _FakeMcParams(email="demoview@example.com")

    mod.authenticate_as_bootstrapped_user(
        msp_params,
        email="demoview@example.com",
        one_time_password="OTP",
        target_mc="review-lab",
        target_mc_params=mc_params,
    )

    # The device-approval call MUST have used mc_params, not msp_params.
    assert captured["pre_approve_params_id"] == id(mc_params)
    assert captured["pre_approve_email"] == "demoview@example.com"


def test_no_target_mc_params_preserves_msp_params_as_pre_approve_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Backwards-compat: when ``target_mc_params`` is omitted, device-approval
    still receives ``msp_params`` as before. Existing apply paths and tests
    that don't thread the MC params don't change behaviour."""
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    captured: dict[str, Any] = {}

    def _fake_pre_approve(params: Any, target_email: str, *, device_id: Any = None) -> Any:
        captured["pre_approve_params_id"] = id(params)
        return MagicMock(deviceResponses=[])

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _fake_pre_approve)
    monkeypatch.setattr(
        mod,
        "_run_login_flow",
        lambda params, **kw: setattr(params, "session_token", "ok"),
    )
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )

    msp_params = _FakeMspParams()
    mod.authenticate_as_bootstrapped_user(
        msp_params,
        email="demo@acme.com",
        one_time_password="OTP",
        target_mc="review-lab",
    )
    assert captured["pre_approve_params_id"] == id(msp_params)


def test_pre_approval_runtime_error_is_wrapped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    def _boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("device API down")

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _boom)

    with pytest.raises(CapabilityError, match="pre-approval before auth-as-user"):
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )


def test_device_retry_pre_approval_failure_is_wrapped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    calls = {"pre": 0}

    def _pre_approve(*_args: Any, **_kwargs: Any) -> Any:
        calls["pre"] += 1
        if calls["pre"] == 2:
            raise RuntimeError("approval retry failed")
        return MagicMock(deviceResponses=[])

    def _device_not_approved(*_args: Any, **_kwargs: Any) -> None:
        raise _DeviceNotApproved("device_needs_approval")

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", _pre_approve)
    monkeypatch.setattr(mod, "_run_login_flow", _device_not_approved)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(
        mod, "_LOGIN_DEVICE_NOT_APPROVED_EXCEPTIONS", (_DeviceNotApproved,), raising=False
    )

    with pytest.raises(CapabilityError, match="retry pre-approval failed") as exc_info:
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )

    assert "device-approve" in (exc_info.value.next_action or "")


def test_password_complexity_exhaustion_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    login_attempts = {"count": 0}

    def _always_complexity_rejected(*_args: Any, **_kwargs: Any) -> None:
        login_attempts["count"] += 1
        raise _PasswordComplexityRejected("password rules")

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", lambda *_args, **_kwargs: MagicMock())
    monkeypatch.setattr(mod, "_run_login_flow", _always_complexity_rejected)
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(
        mod,
        "_generate_permanent_password",
        lambda p, attempt=0: f"PWD-{login_attempts['count']}",
    )
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )
    monkeypatch.setattr(
        mod, "_LOGIN_COMPLEXITY_REJECTED_EXCEPTIONS", (_PasswordComplexityRejected,), raising=False
    )

    with pytest.raises(CapabilityError, match="password complexity rejected"):
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )

    assert login_attempts["count"] == 3


def test_unknown_login_failure_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    monkeypatch.setattr(mod, "_pre_approve_devices_for_user", lambda *_args, **_kwargs: MagicMock())
    monkeypatch.setattr(
        mod,
        "_run_login_flow",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("mystery")),
    )
    monkeypatch.setattr(mod, "_run_sync_down", lambda p: None)
    monkeypatch.setattr(mod, "_generate_permanent_password", lambda p: "PWD")
    monkeypatch.setattr(
        mod,
        "_create_user_keeper_params",
        lambda **kw: _FakeUserParams(user=kw["email"], password=kw["one_time_password"]),
    )

    with pytest.raises(CapabilityError, match="unexpected login failure") as exc_info:
        mod.authenticate_as_bootstrapped_user(
            _FakeMspParams(),
            email="demo@acme.com",
            one_time_password="OTP",
            target_mc="review-lab",
        )

    assert "Commander upstream logs" in (exc_info.value.next_action or "")


def test_create_user_keeper_params_carries_device_identity_and_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    class KeeperParams:
        def __init__(self) -> None:
            self.config: dict[str, Any] = {}

    keepercommander = types.ModuleType("keepercommander")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    params_module = types.ModuleType("keepercommander.params")
    params_module.KeeperParams = KeeperParams
    keepercommander.params = params_module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.params", params_module)

    msp_params = _FakeMspParams()
    msp_params.server = "keepersecurity.eu"  # type: ignore[attr-defined]

    user_params = mod._create_user_keeper_params(
        msp_params=msp_params,
        email="demo@acme.com",
        one_time_password="OTP",
        target_mc="ignored",
    )

    assert user_params.user == "demo@acme.com"
    assert user_params.password == "OTP"
    assert user_params.device_token == "msp-device-token-abc"
    assert user_params.device_private_key == "MSP-PRIVATE-KEY-BYTES"
    assert user_params.config["device_token"] == "msp-device-token-abc"
    assert user_params.config["private_key"] == "MSP-PRIVATE-KEY-BYTES"
    assert user_params.server == "keepersecurity.eu"


def test_run_login_flow_noninteractive_callbacks_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    callback = {"name": "on_device_approval"}

    class LoginUi:
        pass

    class LoginV3Flow:
        def __init__(self, *, login_ui: Any) -> None:
            self.login_ui = login_ui

        def login(self, params: Any, *, new_password_if_reset_required: str) -> None:
            getattr(self.login_ui, callback["name"])(object())

    keepercommander = types.ModuleType("keepercommander")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    loginv3 = types.ModuleType("keepercommander.loginv3")
    loginv3.LoginV3Flow = LoginV3Flow
    auth = types.ModuleType("keepercommander.auth")
    auth.__path__ = []  # type: ignore[attr-defined]
    login_steps = types.ModuleType("keepercommander.auth.login_steps")
    login_steps.LoginUi = LoginUi
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.loginv3", loginv3)
    monkeypatch.setitem(sys.modules, "keepercommander.auth", auth)
    monkeypatch.setitem(sys.modules, "keepercommander.auth.login_steps", login_steps)

    expected = {
        "on_device_approval": "device_needs_approval",
        "on_two_factor": "REQUIRES_2FA",
        "on_password": "invalid auth hash",
        "on_sso_redirect": "SSO redirect not supported",
        "on_sso_data_key": "SSO data-key flow not supported",
    }
    for name, message in expected.items():
        callback["name"] = name
        with pytest.raises(RuntimeError, match=message):
            mod._run_login_flow(object(), new_password_if_reset_required="new-password")


def test_generate_permanent_password_respects_complexity_length() -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user as mod

    class _Params:
        enforcements = {"password_complexity": "40,5,5,5,5"}

    pwd = mod._generate_permanent_password(_Params())

    assert len(pwd) >= 40
    assert any(ch.isupper() for ch in pwd)
    assert any(ch.islower() for ch in pwd)
    assert any(ch.isdigit() for ch in pwd)
    assert any(ch in "!@#$%^&*-_=+" for ch in pwd)
