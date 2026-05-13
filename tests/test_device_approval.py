"""Tests for ``keeper_manifest.providers._commander_mixins.device_approval``.

The helper pre-approves pending-device-approval requests for a target user as
part of the auth-as-user flow used by ``msp-target-admin-bootstrap.v1`` (and,
in Phase A.3, the server-side TOTP enrolment wire). The caller already holds
an authenticated MSP/MC ``KeeperParams`` session; this helper does the
narrow "find the pending devices for this email and approve them" job.

Contract pinned by these tests:

* No pending devices → clean NOOP, returns an empty-list response, logs INFO.
* Single / multiple pending devices for the target user → all approved in
  one bulk REST call; response carries the per-device outcomes.
* ``device_id=`` filter narrows approval to a single device whose
  ``encrypted_device_token`` matches that prefix.
* API error wraps as :class:`CapabilityError` with a precise ``next_action``
  pointing the operator at ``enterprise device-approve <email>``.
* Target user missing from ``mc_params.enterprise['users']`` → clean
  :class:`CapabilityError` (we never silently approve a stranger).

The helper is exercised offline by monkeypatching the lazy-imports for
``keepercommander.api`` / ``keepercommander.proto.enterprise_pb2`` plus the
single ``_perform_device_approval`` hook (which is the one piece that, in
production, runs ECDH crypto + a ``communicate_rest`` round trip).
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.errors import CapabilityError


# ---------------------------------------------------------------------------
# Fixtures / fakes
# ---------------------------------------------------------------------------


class _FakeMcParams:
    """Minimal stand-in for ``KeeperParams`` covering the surface our helper reads."""

    def __init__(
        self,
        *,
        users: list[dict[str, Any]] | None = None,
        pending_devices: list[dict[str, Any]] | None = None,
    ) -> None:
        self.enterprise: dict[str, Any] = {
            "users": list(users or []),
            "devices_request_for_admin_approval": list(pending_devices or []),
        }


class _FakeDeviceResponse:
    """Stand-in for ``enterprise_pb2.ApproveUserDeviceResponse``."""

    def __init__(
        self, *, enterprise_user_id: int, failed: bool = False, message: str = ""
    ) -> None:
        self.enterpriseUserId = enterprise_user_id
        self.failed = failed
        self.message = message


class _FakeApproveResponse:
    """Stand-in for ``enterprise_pb2.ApproveUserDevicesResponse``."""

    def __init__(self, *, deviceResponses: list[_FakeDeviceResponse] | None = None) -> None:
        self.deviceResponses = list(deviceResponses or [])


def _user(*, email: str, eid: int) -> dict[str, Any]:
    return {"username": email, "enterprise_user_id": eid}


def _pending(*, eid: int, token_hex: str = "deadbeef" * 8) -> dict[str, Any]:
    """Pending-device shape matching ``params.enterprise['devices_request_for_admin_approval']``."""
    # Commander stores the token as base64-url-encoded text in this dict;
    # for our offline tests the value is opaque — the helper reads it but
    # never decodes (decoding happens inside _perform_device_approval).
    return {
        "enterprise_user_id": eid,
        "encrypted_device_token": token_hex,
        "device_public_key": "fake-pub-key-base64url",
    }


# ---------------------------------------------------------------------------
# Test 1 — no pending devices is a clean NOOP
# ---------------------------------------------------------------------------


def test_no_pending_devices_returns_empty_response_and_logs_info(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """When the target user has no pending device-approval rows the helper logs
    INFO and returns an empty ApproveUserDevicesResponse without touching the
    REST hook."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    perform = MagicMock(name="_perform_device_approval")
    monkeypatch.setattr(mod, "_perform_device_approval", perform)

    params = _FakeMcParams(
        users=[_user(email="demo@acme.com", eid=42)],
        pending_devices=[],
    )

    with caplog.at_level(logging.INFO, logger=mod.LOGGER.name):
        rs = mod.approve_user_devices(params, "demo@acme.com")

    assert hasattr(rs, "deviceResponses")
    assert list(rs.deviceResponses) == []
    perform.assert_not_called()
    assert any(
        "no pending device-approval requests" in rec.getMessage().lower()
        for rec in caplog.records
    )


# ---------------------------------------------------------------------------
# Test 2 — single pending device → one approval
# ---------------------------------------------------------------------------


def test_single_pending_device_is_approved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One pending device for the target user → helper builds one
    ApproveUserDeviceRequest and dispatches it."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    captured: dict[str, Any] = {}

    def _fake_perform(params: Any, ent_user_id: int, devices: list[dict[str, Any]]) -> Any:
        captured["params"] = params
        captured["ent_user_id"] = ent_user_id
        captured["devices"] = list(devices)
        return _FakeApproveResponse(
            deviceResponses=[_FakeDeviceResponse(enterprise_user_id=ent_user_id)]
        )

    monkeypatch.setattr(mod, "_perform_device_approval", _fake_perform)

    params = _FakeMcParams(
        users=[_user(email="demo@acme.com", eid=42)],
        pending_devices=[_pending(eid=42, token_hex="aaaa1111aaaa1111")],
    )
    rs = mod.approve_user_devices(params, "demo@acme.com")

    assert captured["ent_user_id"] == 42
    assert len(captured["devices"]) == 1
    assert captured["devices"][0]["encrypted_device_token"] == "aaaa1111aaaa1111"
    assert len(rs.deviceResponses) == 1
    assert rs.deviceResponses[0].enterpriseUserId == 42
    assert rs.deviceResponses[0].failed is False


# ---------------------------------------------------------------------------
# Test 3 — multiple pending devices → all approved in one call
# ---------------------------------------------------------------------------


def test_multiple_pending_devices_all_approved_in_single_bulk_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Three pending devices for the target user → one bulk approval call
    with three sub-requests, three responses returned."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    perform_calls: list[int] = []

    def _fake_perform(params: Any, ent_user_id: int, devices: list[dict[str, Any]]) -> Any:
        perform_calls.append(len(devices))
        return _FakeApproveResponse(
            deviceResponses=[
                _FakeDeviceResponse(enterprise_user_id=ent_user_id) for _ in devices
            ]
        )

    monkeypatch.setattr(mod, "_perform_device_approval", _fake_perform)

    params = _FakeMcParams(
        users=[_user(email="demo@acme.com", eid=42)],
        pending_devices=[
            _pending(eid=42, token_hex="11111111" * 4),
            _pending(eid=42, token_hex="22222222" * 4),
            _pending(eid=42, token_hex="33333333" * 4),
            # Different user — must be filtered out:
            _pending(eid=99, token_hex="99999999" * 4),
        ],
    )
    rs = mod.approve_user_devices(params, "demo@acme.com")

    # Single bulk call:
    assert perform_calls == [3]
    # All three target-user devices in the response:
    assert len(rs.deviceResponses) == 3


# ---------------------------------------------------------------------------
# Test 4 — explicit device_id filter
# ---------------------------------------------------------------------------


def test_explicit_device_id_filter_approves_only_matching_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``device_id=<token-prefix>`` narrows approval to that single device."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    captured_devices: list[dict[str, Any]] = []

    def _fake_perform(params: Any, ent_user_id: int, devices: list[dict[str, Any]]) -> Any:
        captured_devices.extend(devices)
        return _FakeApproveResponse(
            deviceResponses=[_FakeDeviceResponse(enterprise_user_id=ent_user_id)]
        )

    monkeypatch.setattr(mod, "_perform_device_approval", _fake_perform)

    params = _FakeMcParams(
        users=[_user(email="demo@acme.com", eid=42)],
        pending_devices=[
            _pending(eid=42, token_hex="aaaa" * 8),
            _pending(eid=42, token_hex="bbbb" * 8),
        ],
    )
    # device_id is the encrypted_device_token (or its base64-url string form);
    # accept either bytes or str — the helper does prefix matching.
    rs = mod.approve_user_devices(params, "demo@acme.com", device_id="aaaa" * 8)

    assert len(captured_devices) == 1
    assert captured_devices[0]["encrypted_device_token"] == "aaaa" * 8
    assert len(rs.deviceResponses) == 1


# ---------------------------------------------------------------------------
# Test 5 — REST API error → CapabilityError with operator next_action
# ---------------------------------------------------------------------------


def test_api_error_raises_capability_error_with_operator_next_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``_perform_device_approval`` raising → :class:`CapabilityError` carrying
    a ``next_action`` that points operators at the manual command path."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    def _boom(params: Any, ent_user_id: int, devices: list[dict[str, Any]]) -> Any:
        raise RuntimeError("backend exploded")

    monkeypatch.setattr(mod, "_perform_device_approval", _boom)

    params = _FakeMcParams(
        users=[_user(email="demo@acme.com", eid=42)],
        pending_devices=[_pending(eid=42)],
    )
    with pytest.raises(CapabilityError) as excinfo:
        mod.approve_user_devices(params, "demo@acme.com")

    err = excinfo.value
    assert "approve" in (err.reason or "").lower()
    assert err.next_action and "enterprise device-approve" in err.next_action


# ---------------------------------------------------------------------------
# Test 6 — missing target user → CapabilityError
# ---------------------------------------------------------------------------


def test_missing_target_user_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Email not present in ``mc_params.enterprise['users']`` → clean
    :class:`CapabilityError`. We do not silently fall through to "no pending"
    because the caller specifically asked us to approve a real user."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    perform = MagicMock(name="_perform_device_approval")
    monkeypatch.setattr(mod, "_perform_device_approval", perform)

    params = _FakeMcParams(
        users=[_user(email="someone-else@acme.com", eid=10)],
        pending_devices=[_pending(eid=10)],
    )
    with pytest.raises(CapabilityError) as excinfo:
        mod.approve_user_devices(params, "demo@acme.com")

    err = excinfo.value
    assert "demo@acme.com" in (err.reason or "")
    perform.assert_not_called()


# ---------------------------------------------------------------------------
# Test 7 — API error message includes the email so the operator knows who
# ---------------------------------------------------------------------------


def test_api_error_includes_target_email_in_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defence-in-depth: the CapabilityError's reason string must mention the
    target email so the operator's runbook entry is unambiguous."""
    from keeper_manifest.providers._commander_mixins import device_approval as mod

    def _boom(params: Any, ent_user_id: int, devices: list[dict[str, Any]]) -> Any:
        raise RuntimeError("rpc failure")

    monkeypatch.setattr(mod, "_perform_device_approval", _boom)

    params = _FakeMcParams(
        users=[_user(email="luna@acme.com", eid=7)],
        pending_devices=[_pending(eid=7)],
    )
    with pytest.raises(CapabilityError) as excinfo:
        mod.approve_user_devices(params, "luna@acme.com")
    assert "luna@acme.com" in (excinfo.value.reason or "")
