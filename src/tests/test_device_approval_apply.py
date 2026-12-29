"""Apply-adjacent tests for Commander device approval helper paths."""

from __future__ import annotations

import builtins
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins import device_approval


def test_apply_device_approval_none_device_id_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 1001}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 1001, "encrypted_device_token": "dG9rZW4x"},
            ],
        }
    )
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )

    with pytest.raises(CapabilityError, match="device_id is required"):
        device_approval.approve_user_devices(params, "ADMIN@example.com")

    assert dispatched == []


def test_apply_device_approval_empty_pending_fails_closed() -> None:
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 1001}],
            "devices_request_for_admin_approval": [],
        }
    )

    with pytest.raises(CapabilityError, match="did not match exactly one"):
        device_approval.approve_user_devices(params, "ADMIN@example.com", device_id="dG9rZW4x")


def test_apply_device_approval_two_pending_devices_negative_holdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_b64 = "ZXhwZWN0ZWQtZGV2aWNlLXRva2Vu"
    expected_raw = b"expected-device-token"
    unrelated_b64 = "dW5yZWxhdGVkLWF0dGFja2VyLXRva2Vu"
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "target@example.com", "enterprise_user_id": 42}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 42, "encrypted_device_token": expected_b64},
                {"enterprise_user_id": 42, "encrypted_device_token": unrelated_b64},
            ],
        }
    )
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: (
            dispatched.append(list(rows)) or SimpleNamespace(deviceResponses=rows)
        ),
    )

    # Exact string match selects ONLY the expected device.
    device_approval.approve_user_devices(params, "target@example.com", device_id=expected_b64)
    assert len(dispatched) == 1
    assert [r["encrypted_device_token"] for r in dispatched[0]] == [expected_b64]

    # Exact raw bytes (LoginV3API.get_device_id shape) selects ONLY the expected device.
    dispatched.clear()
    device_approval.approve_user_devices(params, "target@example.com", device_id=expected_raw)
    assert len(dispatched) == 1
    assert [r["encrypted_device_token"] for r in dispatched[0]] == [expected_b64]

    # None, empty, whitespace, prefix, and unmatched tokens select 0 and fail closed.
    dispatched.clear()
    for bad_token in (None, "", "   ", b"", b"   ", expected_b64[:10], "no-such-device-token"):
        with pytest.raises(CapabilityError):
            device_approval.approve_user_devices(params, "target@example.com", device_id=bad_token)
    assert dispatched == []


def test_apply_device_approval_duplicate_exact_token_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tok = "ZHVwbGljYXRlLXRva2Vu"
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "target@example.com", "enterprise_user_id": 7}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 7, "encrypted_device_token": tok},
                {"enterprise_user_id": 7, "encrypted_device_token": tok},
            ],
        }
    )
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )

    with pytest.raises(CapabilityError, match="ambiguous"):
        device_approval.approve_user_devices(params, "target@example.com", device_id=tok)
    assert dispatched == []


def test_apply_device_approval_explicit_bulk_api_separate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 1001}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 1001, "encrypted_device_token": "tok-1"},
                {"enterprise_user_id": 1001, "encrypted_device_token": "tok-2"},
            ],
        }
    )
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: (
            dispatched.append(list(rows)) or SimpleNamespace(deviceResponses=rows)
        ),
    )

    response = device_approval.approve_all_user_devices_explicit(params, "ADMIN@example.com")
    assert len(response.deviceResponses) == 2
    assert [r["encrypted_device_token"] for r in dispatched[0]] == ["tok-1", "tok-2"]


def test_apply_device_approval_explicit_bulk_empty_is_noop() -> None:
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 1001}],
            "devices_request_for_admin_approval": [],
        }
    )
    response = device_approval.approve_all_user_devices_explicit(params, "ADMIN@example.com")
    assert response.deviceResponses == []


def test_apply_device_approval_missing_user_raises_capability_error() -> None:
    params = SimpleNamespace(enterprise={"users": [], "devices_request_for_admin_approval": []})

    with pytest.raises(CapabilityError, match="target user"):
        device_approval.approve_user_devices(params, "admin@example.com", device_id="tok-1")


def test_apply_device_approval_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    importer = builtins.__import__

    def _block_api(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "keepercommander" and "api" in (args[2] if len(args) > 2 else ()):
            raise ImportError("blocked api")
        if name == "keepercommander.api":
            raise ImportError("blocked api")
        return importer(name, *args, **kwargs)

    monkeypatch.setitem(sys.modules, "keepercommander.api", None)
    monkeypatch.setattr(builtins, "__import__", _block_api)

    with pytest.raises(CapabilityError, match="keepercommander.api unavailable"):
        device_approval._import_commander_api()
